use crate::error::DefenderEventError;
use crate::suricata::{clean, clean_identity, cut_text, identity_text, is_unsafe, non_empty, MAX_FIELD_CHARS, REPLACEMENT};
use crate::sysmon::WINDOWS_OS_TYPE;
use crate::sysmon_input::{parse_event, RawEvent, MAX_FIELD_BYTES};
use crate::types::Fields;
use crate::winsec::{system_time, WINSEC_MODULE};
use core_export::ecs::{blank_event, EcsEvent, EventFields, FileFields, HostFields, MalwareFields, OsFields, OstyrFields, ProcessFields, UserFields};


pub const DEFENDER_PROVIDER: &str = "Microsoft-Windows-Windows Defender";


pub const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";


pub const DEFENDER_DATASET: &str = "windows.defender";


pub const MALWARE_CATEGORY: &str = "malware";


pub const MAX_RAW_PATH_CHARS: usize = 4_096;


pub const MISSING_THREAT_LABEL: &str = "defender_missing_threat_name";


const UNKNOWN_PROCESS: &str = "Unknown";


const PATH_SEPARATOR: char = '\\';


const PLAIN_PATH_PREFIX: &str = "file:_";


const CHAIN_MARKERS: [&str; 3] = [";", "->", "\n"];


const THREAT_NAME: &str = "Threat Name";


const SEVERITY_NAME: &str = "Severity Name";


const PATH: &str = "Path";


const PROCESS_NAME: &str = "Process Name";


const DETECTION_USER: &str = "Detection User";


const ACTION_NAME: &str = "Action Name";


const ERROR_CODE: &str = "Error Code";


/// One supported Defender event id: its ECS classification and the optional entries it carries.
#[derive(Debug, Clone, Copy)]
pub struct DefenderKind {
    pub id: u32,
    pub action: &'static str,
    pub kind: &'static str,
    pub kind_type: &'static str,
    pub has_action_name: bool,
    pub has_error_code: bool,
}


pub const DEFENDER_KINDS: &[DefenderKind] = &[
    DefenderKind {
        id: 1116,
        action: "malware_detected",
        kind: "alert",
        kind_type: "info",
        has_action_name: false,
        has_error_code: false,
    },
    DefenderKind {
        id: 1117,
        action: "malware_action_taken",
        kind: "event",
        kind_type: "info",
        has_action_name: true,
        has_error_code: false,
    },
    DefenderKind {
        id: 1118,
        action: "malware_action_failed",
        kind: "event",
        kind_type: "error",
        has_action_name: true,
        has_error_code: true,
    },
    DefenderKind {
        id: 1119,
        action: "malware_critical_failure",
        kind: "event",
        kind_type: "error",
        has_action_name: false,
        has_error_code: true,
    },
];


fn value<'a>(fields: &'a Fields, name: &str) -> Option<&'a String> {
    fields.get(name).filter(|found| !found.is_empty())
}


fn printable(text: &str) -> String {
    text.chars().map(|found| if is_unsafe(found) { REPLACEMENT } else { found }).collect()
}


fn plain_path(raw_path: &str) -> Option<String> {
    raw_path
        .strip_prefix(PLAIN_PATH_PREFIX)
        .filter(|rest| !rest.is_empty() && !CHAIN_MARKERS.iter().any(|marker| rest.contains(marker)))
        .filter(|rest| rest.chars().count() <= MAX_FIELD_CHARS)
        .map(printable)
}


fn process_name(raw: &str) -> Option<String> {
    raw.rsplit(PATH_SEPARATOR)
        .next()
        .filter(|tail| !tail.is_empty() && raw.len() <= MAX_FIELD_BYTES)
        .map(clean_identity)
}


/// The process fields from the one `Process Name` entry: the executable is the whole path, the name its basename; `Unknown` and blank give none.
pub fn process_fields(fields: &Fields) -> Option<ProcessFields> {
    let raw = value(fields, PROCESS_NAME).filter(|found| {
        let trimmed = found.trim_matches(|each: char| each.is_ascii_whitespace());
        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(UNKNOWN_PROCESS)
    });
    non_empty(ProcessFields {
        name: raw.and_then(|found| process_name(found)),
        executable: raw.map(|found| cut_text(&identity_text(found), MAX_RAW_PATH_CHARS)),
        ..ProcessFields::default()
    })
}


fn malware(kind: &DefenderKind, fields: &Fields) -> Option<MalwareFields> {
    non_empty(MalwareFields {
        name: value(fields, THREAT_NAME).map(|name| clean(name)),
        severity: value(fields, SEVERITY_NAME).map(|severity| clean(severity)),
        action: value(fields, ACTION_NAME).filter(|_| kind.has_action_name).map(|action| clean(action)),
        error_code: value(fields, ERROR_CODE).filter(|_| kind.has_error_code).map(|code| clean(code)),
        raw_path: value(fields, PATH).map(|path| cut_text(&printable(path), MAX_RAW_PATH_CHARS)),
    })
}


fn build(raw: &RawEvent, kind: &DefenderKind, time: time::OffsetDateTime) -> EcsEvent {
    let fields = &raw.fields;
    let labels = value(fields, THREAT_NAME)
        .is_none()
        .then(|| (MISSING_THREAT_LABEL.to_string(), "true".to_string()));
    EcsEvent {
        event: EventFields {
            kind: Some(kind.kind.to_string()),
            code: Some(raw.event_id.to_string()),
            category: vec![MALWARE_CATEGORY.to_string()],
            types: vec![kind.kind_type.to_string()],
            action: Some(kind.action.to_string()),
            dataset: Some(DEFENDER_DATASET.to_string()),
            module: Some(WINSEC_MODULE.to_string()),
            provider: Some(DEFENDER_PROVIDER.to_string()),
            ..EventFields::default()
        },
        host: Some(HostFields {
            name: raw.computer.as_ref().filter(|name| !name.is_empty()).map(|name| clean_identity(name)),
            os: Some(OsFields {
                kind: Some(WINDOWS_OS_TYPE.to_string()),
            }),
            ..HostFields::default()
        }),
        user: non_empty(UserFields {
            name: value(fields, DETECTION_USER).map(|user| clean_identity(user)),
            ..UserFields::default()
        }),
        process: process_fields(fields),
        file: non_empty(FileFields {
            path: value(fields, PATH).and_then(|path| plain_path(path)),
            ..FileFields::default()
        }),
        labels: labels.into_iter().collect(),
        ostyr: malware(kind, fields).map(|found| OstyrFields {
            malware: Some(found),
            ..OstyrFields::default()
        }),
        ..blank_event(time)
    }
}


fn check_origin(raw: &RawEvent) -> Result<(), DefenderEventError> {
    if raw.provider.as_deref() != Some(DEFENDER_PROVIDER) {
        Err(DefenderEventError::Provider)
    } else if raw.channel.as_deref() != Some(DEFENDER_CHANNEL) {
        Err(DefenderEventError::Channel)
    } else {
        Ok(())
    }
}


/// Normalises one rendered Defender/Operational detection event (ids 1116 to 1119) to an ECS malware event; any other id is `Unknown`.
pub fn normalise_defender(text: &str) -> Result<EcsEvent, DefenderEventError> {
    let raw = parse_event(text)?;
    check_origin(&raw)?;
    let kind = DEFENDER_KINDS
        .iter()
        .find(|found| found.id == raw.event_id)
        .ok_or(DefenderEventError::Unknown(raw.event_id))?;
    Ok(build(&raw, kind, system_time(&raw)?))
}
