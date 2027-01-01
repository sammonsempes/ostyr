use crate::error::FimError;
use crate::exec_events::{now_text, with_host};
use crate::model::{
    FimFile, FimOrigin, FimOriginLine, FimPlan, FimRecord, HostLook, LinuxFile, Losses, Report, SourceSettings, LOSS_COUNT, MAX_PLANTED_BYTES,
};
use crate::types::{FimVerdict, HostLookFn, ReadBytesFn};
use core_audit::ecs::ECS_VERSION;
use core_config::error::ConfigError;
use core_config::load::load_file;
use linux_fim::classify::{classify, declared, oversized_of};
use linux_fim::cli::parse_planted;
use linux_fim::limits::default_limits;
use linux_fim::model::{FimEvent, WatchSets};
use linux_fim::policy::{policy_names, watch_sets, with_planted};
use linux_fim::roles::load_roles;
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


/// The most characters of a refusal reason that reach the reload audit.
pub const MAX_REASON_CHARS: usize = 256;


pub const DATASET_FIM: &str = "ostyr.fim";


/// The line cannot name the changed file.
pub const ACTION_BLIND: &str = "fim_blind";


pub const ACTION_HONEYTOKEN: &str = "fim_honeytoken";


/// A container changed a file of the host through a mount of a host directory.
pub const ACTION_CONTAINER_HOST: &str = "fim_container_host";


/// A container changed its own file of a watched name, or a user who is not root acted from a cgroup and a mount namespace of his own.
pub const ACTION_CONTAINER: &str = "fim_container";


/// The program was started by another user than root; often an attempt the kernel refused.
pub const ACTION_NON_ROOT: &str = "fim_non_root";


pub const ACTION_UNCERTAIN: &str = "fim_uncertain";


pub const ACTION_CHANGE: &str = "fim_change";


/// The `event.action` and the fixed word of each cause that may hide a change, in the order of `loss_flags`.
pub const LOSSES: [(&str, &str); LOSS_COUNT] = [
    ("fim_line_too_long", "line_too_long"),
    ("fim_line_unreadable", "line_unreadable"),
    ("fim_spool_full", "spool_full"),
    ("fim_file_missed", "file_missed"),
    ("fim_records_cut", "records_cut"),
];


/// Seconds between two records of one cause.
pub const FIM_BLIND_SECONDS: u64 = 60;


/// The records any local user can cause are written only while the spool holds less than its bound divided by this.
pub const FIM_WEAK_SPOOL_DIVISOR: u64 = 16;


/// The most weak records of one poll, and apart from them the most records without a file name.
pub const MAX_WEAK_FIM_PER_PASS: u64 = 10;


/// The member every kprobe event of the sensor has.
const KPROBE_MEMBER: &str = "\"process_kprobe\"";


/// The characters of a container id in a record, as in the exec events.
pub const CONTAINER_ID_CHARS: usize = 12;


/// The word for a container id that is not the hexadecimal text of a runtime.
pub const UNKNOWN_CONTAINER: &str = "unknown";


const ROOT_UID: u32 = 0;


const NANOS_PER_SECOND: i128 = 1_000_000_000;


/// How much older than the event, or newer than the clock, the change of the host's file may be dated.
pub const HOST_CHANGE_TOLERANCE_NANOS: i128 = NANOS_PER_SECOND;


/// The plan from the bytes of the table and of `planted.tsv`, each read once: the role must exist and every planted path be a honeytoken of it or a directory above one.
pub fn plan_from_bytes(role_name: &str, table: &[u8], planted: &[u8]) -> Result<FimPlan, FimError> {
    let limits = default_limits();
    let table_text = std::str::from_utf8(table).map_err(|_| FimError::TableNotUtf8)?;
    let planted_text = std::str::from_utf8(planted).map_err(|_| FimError::PlantedNotUtf8)?;
    let parsed = load_roles(table_text, &limits).map_err(FimError::Table)?;
    let found = parsed.roles.into_iter().find(|candidate| candidate.name == role_name);
    let role = match (role_name.is_empty(), found) {
        (true, _) => Err(FimError::EmptyRole),
        (false, None) => Err(FimError::NoRole),
        (false, Some(role)) => Ok(role),
    }?;
    let identities = parse_planted(planted_text).map_err(FimError::Planted)?;
    let sets = watch_sets(&role);
    let undeclared = identities
        .iter()
        .position(|identity| !sets.tokens.contains(&identity.path) && !sets.token_ancestors.contains(&identity.path));
    let mut seen = HashSet::new();
    let duplicate = identities.iter().position(|identity| !seen.insert(identity.path.as_str()));
    match (duplicate, undeclared) {
        (Some(index), _) => Err(FimError::Duplicate { entry: index + 1 }),
        (None, Some(index)) => Err(FimError::Undeclared { entry: index + 1 }),
        (None, None) => Ok(FimPlan {
            role: role_name.to_owned(),
            policies: policy_names(role_name),
            sets: with_planted(sets, identities),
            table_sha256: format!("{:x}", Sha256::digest(table)),
            planted_sha256: format!("{:x}", Sha256::digest(planted)),
        }),
    }
}


/// Names the refusal after the file that holds the cause, the reason cut at `MAX_REASON_CHARS`.
pub fn refusal(file: &Path, error: &FimError) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.display().to_string(),
        reason: error.to_string().chars().take(MAX_REASON_CHARS).collect(),
    }
}


/// Reads the table and `planted.tsv` once each (regular files judged on the handle, capped) and builds the plan from those very bytes.
pub fn load_plan(section: &FimFile, read: ReadBytesFn) -> Result<FimPlan, ConfigError> {
    let table = read(&section.table, default_limits().max_table_bytes as u64)?;
    let planted = read(&section.planted, MAX_PLANTED_BYTES)?;
    plan_from_bytes(&section.role, &table, &planted).map_err(|error| refusal(file_of(section, &error), &error))
}


/// The file that holds the cause: `planted.tsv` for its own errors, the table otherwise.
pub fn file_of<'a>(section: &'a FimFile, error: &FimError) -> &'a Path {
    match error {
        FimError::PlantedNotUtf8 | FimError::Planted(_) | FimError::Undeclared { .. } | FimError::Duplicate { .. } => &section.planted,
        FimError::TableNotUtf8 | FimError::Table(_) | FimError::EmptyRole | FimError::NoRole => &section.table,
    }
}


/// Loads the settings file and, when it has a `fim` section, the plan its files give; any refusal refuses the whole load.
pub fn load_with_plan(path: &Path, read: ReadBytesFn) -> Result<LinuxFile, ConfigError> {
    let file = load_file::<LinuxFile>(path)?;
    let plan = file.fim.as_ref().map(|section| load_plan(section, read)).transpose()?;
    Ok(LinuxFile {
        settings: SourceSettings {
            fim: plan.map(Arc::new),
            ..file.settings
        },
        ..file
    })
}


/// The record that says a change may have been missed: a fixed action and a fixed word, nothing of the lines read.
pub fn loss_line(action: &str, word: &str, timestamp: &str, host: Option<&str>) -> String {
    let event = FimEvent::Oversized {
        policy: word.to_owned(),
        bytes: 0,
    };
    record_line((action, None), &event, &FimOrigin::default(), timestamp, host)
}


/// Whether the cause of each entry of `LOSSES` was met.
pub fn loss_flags(losses: Losses) -> [bool; LOSS_COUNT] {
    [
        losses.line_too_long,
        losses.line_unreadable,
        losses.spool_full,
        losses.file_missed,
        losses.records_cut,
    ]
}


/// Whether a user who is not root can cause records of this action at will, without a change of the host's file.
pub fn is_weak(action: &str) -> bool {
    [ACTION_NON_ROOT, ACTION_CONTAINER, ACTION_UNCERTAIN].contains(&action)
}


/// How many records of the same share the poll already wrote; `None` for an action that is never cut.
pub fn share_used(action: &str, report: &Report) -> Option<u64> {
    if is_weak(action) {
        Some(report.fim_weak)
    } else if action == ACTION_BLIND {
        Some(report.fim_unnamed)
    } else {
        None
    }
}


/// The spool line (kind `agent.fim`) of one file event: the action, the path it is about, who acted and the event; the text fields are the ones linux-fim escaped.
pub fn record_line((action, path): (&str, Option<&str>), event: &FimEvent, origin: &FimOrigin, timestamp: &str, host: Option<&str>) -> String {
    let user = origin.uid.map(|uid| uid.to_string());
    let container = container_id(origin);
    let named = [
        ("file", "path", path),
        ("process", "executable", process_of(event)),
        ("user", "id", user.as_deref()),
        ("container", "id", container),
    ];
    let known = named
        .into_iter()
        .filter_map(|(object, field, text)| text.map(|value| (object, json!({field: value}))));
    let base = [
        ("@timestamp", json!(timestamp)),
        ("ecs", json!({"version": ECS_VERSION})),
        (
            "event",
            json!({"kind": "agent.fim", "category": ["file"], "type": ["change"], "dataset": DATASET_FIM, "action": action}),
        ),
        ("agent", json!({"fim": fields_of(event)})),
    ];
    let line: Map<String, Value> = base.into_iter().chain(known).map(|(name, value)| (name.to_owned(), value)).collect();
    with_host(Value::Object(line), host).to_string()
}


/// The `event.action` of an event and the path it is about; the first match wins, a known user who is not root is never a container on the host's files, and what is not known ends loud.
pub fn verdict_of<'a>(event: &'a FimEvent, origin: &FimOrigin, sets: &WatchSets) -> FimVerdict<'a> {
    let path = path_of(event, sets);
    let contained = in_container(origin);
    let other_user = is_other_user(origin);
    let host_path = dentry_of(event).filter(|_| contained && !other_user);
    if is_blind(event) {
        (ACTION_BLIND, path)
    } else if is_honeytoken(event) {
        (ACTION_HONEYTOKEN, path)
    } else if host_path.is_some() {
        (ACTION_CONTAINER_HOST, host_path)
    } else if contained {
        (ACTION_CONTAINER, path)
    } else if other_user {
        (ACTION_NON_ROOT, path)
    } else if is_elsewhere(event) || !path.is_some_and(|named| declared(named, sets)) {
        (ACTION_UNCERTAIN, path)
    } else {
        (ACTION_CHANGE, path)
    }
}


/// The verdict once the host's own file was looked at, one look for a line, and whether that look was due but the line gives no time to compare.
pub fn settled_verdict<'a>(
    event: &'a FimEvent,
    origin: &FimOrigin,
    sets: &WatchSets,
    at: Option<i128>,
    host_look: HostLookFn,
) -> (FimVerdict<'a>, bool) {
    let (action, path) = verdict_of(event, origin, sets);
    let asked = path.filter(|named| action == ACTION_CONTAINER && !is_other_user(origin) && declared(named, sets));
    let on_host = asked.zip(at).is_some_and(|(named, event_at)| changed_on_host(named, event_at, host_look));
    let settled = if on_host { ACTION_CONTAINER_HOST } else { action };
    ((settled, path), asked.is_some() && at.is_none())
}


/// Whether the path of the host, or the nearest folder above it that is there (never `/`), changed no earlier than the event.
pub fn changed_on_host(path: &str, event_at: i128, host_look: HostLookFn) -> bool {
    Path::new(path)
        .ancestors()
        .take_while(|level| level.parent().is_some())
        .find_map(|level| {
            host_look(level)
                .inspect_err(|error| tracing::debug!(%error, "no look at the path of a container on this host"))
                .ok()
        })
        .is_some_and(|found| found.changed >= event_at - HOST_CHANGE_TOLERANCE_NANOS && found.changed <= found.now + HOST_CHANGE_TOLERANCE_NANOS)
}


/// The production `HostLookFn`: `lstat`, nothing opened or followed; the change time, because `touch` sets the modification time.
pub fn look_at_host(path: &Path) -> io::Result<HostLook> {
    path.symlink_metadata().map(|found| HostLook {
        changed: i128::from(found.ctime()) * NANOS_PER_SECOND + i128::from(found.ctime_nsec()),
        now: OffsetDateTime::now_utc().unix_timestamp_nanos(),
    })
}


/// The time of the hook in nanoseconds since the epoch, `None` when the line gives none that can be read (logged without its text).
pub fn time_of(raw: Option<&RawValue>) -> Option<i128> {
    let at = raw
        .and_then(|value| serde_json::from_str::<String>(value.get()).ok())
        .and_then(|text| OffsetDateTime::parse(&text, &Rfc3339).ok())
        .map(OffsetDateTime::unix_timestamp_nanos);
    if at.is_none() {
        tracing::debug!("export line without a readable time");
    }
    at
}


/// Whether the user is known and not root.
pub fn is_other_user(origin: &FimOrigin) -> bool {
    origin.uid.is_some_and(|uid| uid != ROOT_UID)
}


/// Whether the event cannot name a file: no path in the line, or a line over the caps.
pub fn is_blind(event: &FimEvent) -> bool {
    matches!(event, FimEvent::MissingPath { .. } | FimEvent::Oversized { .. })
}


/// Whether linux-fim proved by inode that a planted file was reached.
pub fn is_honeytoken(event: &FimEvent) -> bool {
    matches!(
        event,
        FimEvent::Honeytoken { .. } | FimEvent::Link { honeytoken: true, .. } | FimEvent::Rename { honeytoken: true, .. }
    )
}


/// Whether the file may be another one than its path says: another mount namespace, or a path that a mount makes ambiguous.
pub fn is_elsewhere(event: &FimEvent) -> bool {
    match event {
        FimEvent::Write {
            mount_ambiguous,
            foreign_mount_ns,
            ..
        }
        | FimEvent::Link {
            mount_ambiguous,
            foreign_mount_ns,
            ..
        }
        | FimEvent::Rename {
            mount_ambiguous,
            foreign_mount_ns,
            ..
        } => *mount_ambiguous || *foreign_mount_ns,
        FimEvent::Honeytoken { .. } | FimEvent::MissingPath { .. } | FimEvent::Oversized { .. } => false,
    }
}


/// The path the record is about: of a rename or a link the new name, unless only the old one is declared.
pub fn path_of<'a>(event: &'a FimEvent, sets: &WatchSets) -> Option<&'a str> {
    match event {
        FimEvent::Write { path, .. } | FimEvent::Honeytoken { path, .. } => Some(path),
        FimEvent::Rename { source, target, .. } => Some(declared_side(target, source, sets)),
        FimEvent::Link { existing, created, .. } => Some(declared_side(created, existing, sets)),
        FimEvent::MissingPath { .. } | FimEvent::Oversized { .. } => None,
    }
}


pub fn declared_side<'a>(new_name: &'a str, old_name: &'a str, sets: &WatchSets) -> &'a str {
    if !declared(new_name, sets) && declared(old_name, sets) {
        old_name
    } else {
        new_name
    }
}


/// The declared path of the file inside its own filesystem when the event reached it through another mount, the new name first.
pub fn dentry_of(event: &FimEvent) -> Option<&str> {
    match event {
        FimEvent::Write { dentry_path, .. } => dentry_path.as_deref(),
        FimEvent::Link { created_dentry, .. } => created_dentry.as_deref(),
        FimEvent::Rename {
            source_dentry,
            target_dentry,
            ..
        } => target_dentry.as_deref().or(source_dentry.as_deref()),
        FimEvent::Honeytoken { .. } | FimEvent::MissingPath { .. } | FimEvent::Oversized { .. } => None,
    }
}


/// The program linux-fim read and escaped, `None` for a line over the caps.
pub fn process_of(event: &FimEvent) -> Option<&str> {
    match event {
        FimEvent::Write { process, .. }
        | FimEvent::Honeytoken { process, .. }
        | FimEvent::Link { process, .. }
        | FimEvent::Rename { process, .. }
        | FimEvent::MissingPath { process, .. } => Some(process),
        FimEvent::Oversized { .. } => None,
    }
}


/// The first characters of the container id, or `unknown` for any text that is not one; `None` without an id.
pub fn container_id(origin: &FimOrigin) -> Option<&str> {
    origin.docker.as_deref().filter(|text| !text.is_empty()).map(|text| {
        text.get(..CONTAINER_ID_CHARS)
            .filter(|cut| cut.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
            .unwrap_or(UNKNOWN_CONTAINER)
    })
}


/// Whether the process is in a container: a cgroup id alone is a name anyone picks, so its mount namespace must also be known and not the host's.
pub fn in_container(origin: &FimOrigin) -> bool {
    let mount = origin.ns.as_ref().and_then(|namespaces| namespaces.mnt.as_ref());
    let foreign = mount.is_some_and(|found| found.inum.is_some_and(|inum| inum != 0) && found.is_host != Some(true));
    foreign && container_id(origin).is_some()
}


/// Who acted and when, from the same bytes; everything is absent when the line does not have the expected shape (logged without its text).
pub fn origin_of(text: &str) -> FimOriginLine<'_> {
    serde_json::from_str(text).unwrap_or_else(|_| {
        tracing::debug!("export line without a readable origin");
        FimOriginLine::default()
    })
}


/// The record of an export line under the plan, `None` for any other line (also one that is not UTF-8, which the ECS path then counts).
pub fn fim_line(bytes: &[u8], max_line_bytes: u64, plan: &FimPlan, host: Option<&str>, host_look: HostLookFn) -> Option<FimRecord> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| tracing::debug!(%error, "export line is not UTF-8"))
        .ok()?;
    let limit = usize::try_from(max_line_bytes).unwrap_or(usize::MAX);
    classify(text, limit, &plan.policies, &plan.sets).map(|event| {
        let read = origin_of(text);
        let origin = &read.process_kprobe.process;
        let (verdict, unreadable) = settled_verdict(&event, origin, &plan.sets, time_of(read.time), host_look);
        FimRecord {
            action: verdict.0,
            line: record_line(verdict, &event, origin, &now_text(), host),
            unreadable,
        }
    })
}


/// Whether a line that gave no record still names a policy of the plan; the cheap search for a kprobe event comes first.
pub fn names_policy(bytes: &[u8], plan: &FimPlan) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| text.contains(KPROBE_MEMBER) && oversized_of(text, &plan.policies).is_some())
}


pub fn fields_of(event: &FimEvent) -> Value {
    match event {
        FimEvent::Write {
            path,
            process,
            name_match,
            mount_ambiguous,
            foreign_mount_ns,
            dentry_path,
        } => json!({
            "type": "write", "path": path, "process": process, "name_match": name_match,
            "mount_ambiguous": mount_ambiguous, "foreign_mount_ns": foreign_mount_ns, "dentry_path": dentry_path,
        }),
        FimEvent::Honeytoken { path, process } => json!({"type": "honeytoken", "path": path, "process": process}),
        FimEvent::Link {
            existing,
            created,
            process,
            honeytoken,
            name_match,
            mount_ambiguous,
            foreign_mount_ns,
            created_dentry,
        } => json!({
            "type": "link", "existing": existing, "created": created, "process": process, "honeytoken": honeytoken,
            "name_match": name_match, "mount_ambiguous": mount_ambiguous, "foreign_mount_ns": foreign_mount_ns,
            "created_dentry": created_dentry,
        }),
        FimEvent::Rename {
            source,
            target,
            process,
            honeytoken,
            mount_ambiguous,
            foreign_mount_ns,
            source_dentry,
            target_dentry,
        } => json!({
            "type": "rename", "source": source, "target": target, "process": process, "honeytoken": honeytoken,
            "mount_ambiguous": mount_ambiguous, "foreign_mount_ns": foreign_mount_ns,
            "source_dentry": source_dentry, "target_dentry": target_dentry,
        }),
        FimEvent::MissingPath { policy, function, process } => {
            json!({"type": "missing_path", "policy": policy, "function": function, "process": process})
        }
        FimEvent::Oversized { policy, bytes } => json!({"type": "oversized", "policy": policy, "bytes": bytes}),
    }
}
