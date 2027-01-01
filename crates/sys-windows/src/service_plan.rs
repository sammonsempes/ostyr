use crate::job_command::command_line_text;
use crate::types::{Ace, ConfigReadback, ControlAnswer, DirAclError, FailureReadback, ParsedDescriptor, ServiceError, ServicePhase, ServiceSpec};
use crate::types::{Sha256Digest, StatusFields, StopReason};
use crate::walk::split_volume_path;
use sha2::{Digest, Sha256};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;


pub const MAX_SERVICE_NAME_CHARS: usize = 256;


pub const STOP_WAIT_HINT_MILLIS: u32 = 60_000;


pub const START_WAIT_HINT_MILLIS: u32 = 60_000;


pub const RESTART_DELAY_MILLIS: u32 = 60_000;


pub const FAILURE_RESET_SECONDS: u32 = 86_400;


pub const MILLIS_PER_SECOND: u64 = 1_000;


pub const MAX_STOP_HEARTBEATS: u32 = 2_880;


pub const QUERY_BUFFER_BYTES: usize = 8_192;


pub const PROBE_FILE_NAME: &str = "probe";


const CONFIG_STRUCT_BYTES: usize = 64;


const CONFIG_SLACK_UNITS: usize = 24;


pub const HEARTBEAT_DIVISOR: u32 = 2;


pub const SERVICE_STOPPED: u32 = 1;


pub const SERVICE_START_PENDING: u32 = 2;


pub const SERVICE_STOP_PENDING: u32 = 3;


pub const SERVICE_RUNNING: u32 = 4;


pub const ACCEPT_STOP: u32 = 0x1;


pub const ACCEPT_SHUTDOWN: u32 = 0x4;


pub const CONTROL_STOP: u32 = 1;


pub const CONTROL_INTERROGATE: u32 = 4;


pub const CONTROL_SHUTDOWN: u32 = 5;


pub const NO_ERROR: u32 = 0;


pub const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;


pub const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;


pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;


pub const SERVICE_AUTO_START: u32 = 2;


pub const SERVICE_ERROR_NORMAL: u32 = 1;


pub const SERVICE_SID_TYPE_NONE: u32 = 0;


pub const ACTION_NONE: u32 = 0;


pub const ACTION_RESTART: u32 = 1;


pub const ACCOUNT_LOCAL_SYSTEM: &str = "LocalSystem";


pub const DIRECTORY_SDDL: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";


pub const EXECUTABLE_SDDL: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";


pub const SECRET_FILE_SDDL: &str = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";


pub const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";


pub const DEVICE_VOLUME_PREFIX: &str = "\\Device\\HarddiskVolume";


const SID_SYSTEM: &str = "S-1-5-18";


const SID_ADMINISTRATORS: &str = "S-1-5-32-544";


const SID_INTERACTIVE: &str = "S-1-5-4";


const SID_SERVICE: &str = "S-1-5-6";


const MASK_SYSTEM: u32 = 0x0002_01FD;


const MASK_ADMINISTRATORS: u32 = 0x000F_01FF;


const MASK_READERS: u32 = 0x0002_008D;


pub const SERVICE_MODE_WORD: &str = "service";


const PROGRAM_EXTENSION: &str = ".exe";


const RESTART_COUNT: usize = 3;


/// How many heartbeats (one per half hint) cover `budget`, the stop-pending time the caller states; a zero budget or one above `MAX_STOP_HEARTBEATS` beats is refused.
pub fn heartbeat_beats(budget: Duration) -> Result<u32, ServiceError> {
    let interval = u128::from(STOP_WAIT_HINT_MILLIS / HEARTBEAT_DIVISOR);
    let beats = budget.as_millis().div_ceil(interval);
    let counted = u32::try_from(beats).ok().filter(|count| (1..=MAX_STOP_HEARTBEATS).contains(count));
    counted.ok_or(ServiceError::BadStopBudget {
        max_seconds: u64::from(MAX_STOP_HEARTBEATS) * u64::from(STOP_WAIT_HINT_MILLIS / HEARTBEAT_DIVISOR) / MILLIS_PER_SECOND,
    })
}


/// Runs `beat` once per `interval` until `done` is signalled or dropped or `max_beats` beats ran; returns the number of beats.
pub fn heartbeat_loop(done: &Receiver<()>, interval: Duration, max_beats: u32, beat: &mut dyn FnMut()) -> u32 {
    (0..max_beats)
        .find(|_| match done.recv_timeout(interval) {
            Err(RecvTimeoutError::Timeout) => {
                beat();
                false
            }
            _ => true,
        })
        .unwrap_or(max_beats)
}


/// The service name: 1 to `MAX_SERVICE_NAME_CHARS` characters of `[A-Za-z0-9._-]`, no leading `-`.
pub fn validate_service_name(name: &str) -> Result<(), ServiceError> {
    let allowed = name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'));
    let sized = !name.is_empty() && name.chars().count() <= MAX_SERVICE_NAME_CHARS && !name.starts_with('-');
    if allowed && sized {
        Ok(())
    } else {
        Err(ServiceError::BadName {
            max_chars: MAX_SERVICE_NAME_CHARS,
        })
    }
}


/// What the handler answers to a control code: stop and shutdown end the service, interrogate re-reports, every other code (user codes included) is refused.
pub fn control_answer(code: u32) -> ControlAnswer {
    match code {
        CONTROL_STOP => ControlAnswer::Request(StopReason::Stop),
        CONTROL_SHUTDOWN => ControlAnswer::Request(StopReason::Shutdown),
        CONTROL_INTERROGATE => ControlAnswer::Interrogate,
        _ => ControlAnswer::Unsupported,
    }
}


/// The value the handler returns for an answer: `NO_ERROR`, or `ERROR_CALL_NOT_IMPLEMENTED` for a refused code.
pub fn control_reply(answer: ControlAnswer) -> u32 {
    match answer {
        ControlAnswer::Unsupported => ERROR_CALL_NOT_IMPLEMENTED,
        ControlAnswer::Request(_) | ControlAnswer::Interrogate => NO_ERROR,
    }
}


/// The `SERVICE_STATUS` fields of a phase: only a running service accepts stop and shutdown; a non-zero body code is a service specific error.
pub fn status_fields(phase: ServicePhase, checkpoint: u32) -> StatusFields {
    let fields = |state_value, accepted_mask, step, hint| StatusFields {
        state: state_value,
        accepted: accepted_mask,
        checkpoint: step,
        wait_hint: hint,
        exit_code: NO_ERROR,
        specific_code: 0,
    };
    match phase {
        ServicePhase::Starting => fields(SERVICE_START_PENDING, 0, checkpoint, START_WAIT_HINT_MILLIS),
        ServicePhase::Running => fields(SERVICE_RUNNING, ACCEPT_STOP | ACCEPT_SHUTDOWN, 0, 0),
        ServicePhase::Stopping => fields(SERVICE_STOP_PENDING, 0, checkpoint, STOP_WAIT_HINT_MILLIS),
        ServicePhase::Stopped(0) => fields(SERVICE_STOPPED, 0, 0, 0),
        ServicePhase::Stopped(code) => StatusFields {
            exit_code: ERROR_SERVICE_SPECIFIC_ERROR,
            specific_code: code,
            ..fields(SERVICE_STOPPED, 0, 0, 0)
        },
    }
}


/// The checkpoint after `checkpoint`.
pub fn next_checkpoint(checkpoint: u32) -> u32 {
    checkpoint.saturating_add(1)
}


/// One image path field: an absolute local `X:\...` path with no `%` (environment expansion) and no `/`.
pub fn check_image_field(field: &str, value: &str) -> Result<(), ServiceError> {
    let bad = |reason: &'static str| ServiceError::BadPath {
        field: field.to_string(),
        path: value.to_string(),
        reason,
    };
    if value.contains('%') {
        Err(bad("holds a percent sign"))
    } else if value.contains('/') {
        Err(bad("holds a forward slash"))
    } else {
        split_volume_path(value).map(|_| ()).map_err(|_| bad("not an absolute local path"))
    }
}


/// Refuses an image path whose `QUERY_SERVICE_CONFIGW` answer (the structure, the image path, the display name, the account and a small slack) would not fit the `QUERY_BUFFER_BYTES` read-back buffer.
pub fn check_readback_size(name: &str, image: &str) -> Result<(), ServiceError> {
    let units = image.encode_utf16().count() + name.encode_utf16().count() + ACCOUNT_LOCAL_SYSTEM.len() + CONFIG_SLACK_UNITS;
    let max_units = (QUERY_BUFFER_BYTES - CONFIG_STRUCT_BYTES) / U16_BYTES;
    (units <= max_units).then_some(()).ok_or(ServiceError::ImagePathTooLong { max_units })
}


/// The arguments that must be absolute local paths with their positions: all but a first argument that is exactly `SERVICE_MODE_WORD`.
pub fn path_arguments(arguments: &[String]) -> impl Iterator<Item = (usize, &String)> {
    arguments
        .iter()
        .enumerate()
        .filter(|(index, argument)| *index != 0 || argument.as_str() != SERVICE_MODE_WORD)
}


/// The image path: the quoted executable then each argument quoted, every field checked, at most `MAX_COMMAND_LINE_UNITS` units.
pub fn image_path(spec: &ServiceSpec) -> Result<String, ServiceError> {
    validate_service_name(&spec.name)?;
    check_image_field("executable", &spec.executable)?;
    spec.executable
        .to_ascii_lowercase()
        .ends_with(PROGRAM_EXTENSION)
        .then_some(())
        .ok_or_else(|| ServiceError::BadPath {
            field: "executable".to_string(),
            path: spec.executable.clone(),
            reason: "not an .exe",
        })?;
    path_arguments(&spec.arguments).try_for_each(|(index, argument)| check_image_field(&format!("argument {index}"), argument))?;
    let arguments = spec.arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let image = command_line_text(&spec.executable, &arguments)?;
    check_readback_size(&spec.name, &image)?;
    Ok(image)
}


/// Whether a `QueryDosDeviceW` target names a local disk volume (not a network share, a subst drive or a RAM disk mapping).
pub fn is_local_disk_device(target: &str) -> bool {
    target.starts_with(DEVICE_VOLUME_PREFIX)
}


/// The failure actions the installer sets: three restarts after `RESTART_DELAY_MILLIS` and no trailing `ACTION_NONE` (the SCM repeats the last action); reset after a day; also for non-crash failures.
pub fn expected_failure() -> FailureReadback {
    let restarts = std::iter::repeat_n((ACTION_RESTART, RESTART_DELAY_MILLIS), RESTART_COUNT);
    FailureReadback {
        reset_seconds: FAILURE_RESET_SECONDS,
        actions: restarts.collect(),
        on_non_crash: true,
    }
}


/// The configuration the installer expects to read back for an image path.
pub fn expected_config(binary_path: &str) -> ConfigReadback {
    ConfigReadback {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        start_type: SERVICE_AUTO_START,
        error_control: SERVICE_ERROR_NORMAL,
        binary_path: binary_path.to_string(),
        load_order_group: String::new(),
        has_dependencies: false,
        account: ACCOUNT_LOCAL_SYSTEM.to_string(),
        delayed_auto_start: false,
        sid_type: SERVICE_SID_TYPE_NONE,
        failure: expected_failure(),
    }
}


/// Compares a read-back configuration field by field; the first difference is a `Mismatch` naming the field.
pub fn compare_config(expected: &ConfigReadback, actual: &ConfigReadback) -> Result<(), ServiceError> {
    let checks = [
        ("service type", expected.service_type == actual.service_type),
        ("start type", expected.start_type == actual.start_type),
        ("error control", expected.error_control == actual.error_control),
        ("image path", expected.binary_path == actual.binary_path),
        ("load order group", expected.load_order_group == actual.load_order_group),
        ("dependencies", expected.has_dependencies == actual.has_dependencies),
        ("account", expected.account.eq_ignore_ascii_case(&actual.account)),
        ("delayed start", expected.delayed_auto_start == actual.delayed_auto_start),
        ("SID type", expected.sid_type == actual.sid_type),
        ("failure reset period", expected.failure.reset_seconds == actual.failure.reset_seconds),
        ("failure actions", expected.failure.actions == actual.failure.actions),
        ("failure non-crash flag", expected.failure.on_non_crash == actual.failure.on_non_crash),
    ];
    checks
        .iter()
        .find(|(_, same)| !same)
        .map_or(Ok(()), |(field, _)| Err(ServiceError::Mismatch { field: (*field).to_string() }))
}


fn allow(sid: &str, mask: u32) -> Ace {
    Ace {
        kind: 0,
        flags: 0,
        sid: sid.to_string(),
        mask,
    }
}


/// The entries of `SERVICE_SDDL` as `parse_descriptor` reads them back.
pub fn expected_service_aces() -> Vec<Ace> {
    vec![
        allow(SID_SYSTEM, MASK_SYSTEM),
        allow(SID_ADMINISTRATORS, MASK_ADMINISTRATORS),
        allow(SID_INTERACTIVE, MASK_READERS),
        allow(SID_SERVICE, MASK_READERS),
    ]
}


/// Compares the read-back service DACL entry by entry with `expected_service_aces`; a NULL DACL, a count or an entry that differs is a `Mismatch` naming it.
pub fn compare_service_dacl(descriptor: &ParsedDescriptor) -> Result<(), ServiceError> {
    let expected = expected_service_aces();
    let mismatch = |field: String| ServiceError::Mismatch { field };
    let actual = descriptor.dacl.as_ref().ok_or_else(|| mismatch("service DACL (NULL)".to_string()))?;
    (actual.len() == expected.len())
        .then_some(())
        .ok_or_else(|| mismatch("service DACL entry count".to_string()))?;
    expected.iter().zip(actual.iter()).enumerate().try_for_each(|(index, (wanted, found))| {
        if wanted == found {
            Ok(())
        } else {
            Err(mismatch(format!("service DACL entry {index}")))
        }
    })
}


const POINTER_BYTES: usize = std::mem::size_of::<usize>();


const U32_BYTES: usize = std::mem::size_of::<u32>();


const U16_BYTES: usize = std::mem::size_of::<u16>();


const CONFIG_FIXED_BYTES: usize = 12;


const CONFIG_ERROR_OFFSET: usize = 8;


const CONFIG_PATH_OFFSET: usize = CONFIG_FIXED_BYTES.next_multiple_of(POINTER_BYTES);


const CONFIG_GROUP_OFFSET: usize = CONFIG_PATH_OFFSET + POINTER_BYTES;


const CONFIG_TAG_OFFSET: usize = CONFIG_GROUP_OFFSET + POINTER_BYTES;


const CONFIG_DEPENDENCIES_OFFSET: usize = (CONFIG_TAG_OFFSET + U32_BYTES).next_multiple_of(POINTER_BYTES);


const CONFIG_ACCOUNT_OFFSET: usize = CONFIG_DEPENDENCIES_OFFSET + POINTER_BYTES;


const MAX_CONFIG_STRING_UNITS: usize = 32_768;


const FAILURE_MESSAGE_OFFSET: usize = POINTER_BYTES;


const FAILURE_COMMAND_OFFSET: usize = FAILURE_MESSAGE_OFFSET + POINTER_BYTES;


const FAILURE_COUNT_OFFSET: usize = FAILURE_COMMAND_OFFSET + POINTER_BYTES;


const FAILURE_ACTIONS_OFFSET: usize = (FAILURE_COUNT_OFFSET + U32_BYTES).next_multiple_of(POINTER_BYTES);


const ACTION_BYTES: usize = 8;


pub const MAX_FAILURE_ACTIONS: usize = 16;


fn u32_at(bytes: &[u8], offset: usize, what: &'static str) -> Result<u32, ServiceError> {
    bytes
        .get(offset..)
        .and_then(|tail| tail.get(..U32_BYTES))
        .and_then(|slice| <[u8; U32_BYTES]>::try_from(slice).ok())
        .map(u32::from_le_bytes)
        .ok_or(ServiceError::Malformed { what })
}


fn pointed_offset(bytes: &[u8], at: usize, base: usize, what: &'static str) -> Result<Option<usize>, ServiceError> {
    let raw = bytes
        .get(at..)
        .and_then(|tail| tail.get(..POINTER_BYTES))
        .and_then(|slice| <[u8; POINTER_BYTES]>::try_from(slice).ok())
        .map(usize::from_le_bytes)
        .ok_or(ServiceError::Malformed { what })?;
    if raw == 0 {
        Ok(None)
    } else {
        raw.checked_sub(base).map(Some).ok_or(ServiceError::Malformed { what })
    }
}


fn units_from(bytes: &[u8], start: usize, what: &'static str) -> Result<Vec<u16>, ServiceError> {
    let tail = bytes.get(start..).ok_or(ServiceError::Malformed { what })?;
    let units = tail
        .as_chunks::<U16_BYTES>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take(MAX_CONFIG_STRING_UNITS + 1)
        .take_while(|unit| *unit != 0)
        .collect::<Vec<u16>>();
    if units.len() > MAX_CONFIG_STRING_UNITS {
        Err(ServiceError::Malformed { what })
    } else {
        Ok(units)
    }
}


fn string_at(bytes: &[u8], at: usize, base: usize, what: &'static str) -> Result<String, ServiceError> {
    match pointed_offset(bytes, at, base, what)? {
        None => Ok(String::new()),
        Some(start) => String::from_utf16(&units_from(bytes, start, what)?).map_err(|_| ServiceError::Malformed { what }),
    }
}


/// The fields of a `QUERY_SERVICE_CONFIGW` buffer whose string pointers point inside the buffer (`base` is its address); the SID type, the delayed start and the failure actions come from other queries and are left empty.
pub fn parse_config(bytes: &[u8], base: usize) -> Result<ConfigReadback, ServiceError> {
    let has_dependencies = match pointed_offset(bytes, CONFIG_DEPENDENCIES_OFFSET, base, "dependencies")? {
        None => false,
        Some(start) => !units_from(bytes, start, "dependencies")?.is_empty(),
    };
    Ok(ConfigReadback {
        service_type: u32_at(bytes, 0, "service type")?,
        start_type: u32_at(bytes, U32_BYTES, "start type")?,
        error_control: u32_at(bytes, CONFIG_ERROR_OFFSET, "error control")?,
        binary_path: string_at(bytes, CONFIG_PATH_OFFSET, base, "image path")?,
        load_order_group: string_at(bytes, CONFIG_GROUP_OFFSET, base, "load order group")?,
        has_dependencies,
        account: string_at(bytes, CONFIG_ACCOUNT_OFFSET, base, "account")?,
        delayed_auto_start: false,
        sid_type: SERVICE_SID_TYPE_NONE,
        failure: FailureReadback {
            reset_seconds: 0,
            actions: Vec::new(),
            on_non_crash: false,
        },
    })
}


fn read_actions(bytes: &[u8], offset: usize, count: usize) -> Result<Vec<(u32, u32)>, ServiceError> {
    (0..count)
        .map(|index| {
            let at = offset + index * ACTION_BYTES;
            Ok((u32_at(bytes, at, "failure action")?, u32_at(bytes, at + U32_BYTES, "failure action")?))
        })
        .collect()
}


/// The reset period and the actions of a `SERVICE_FAILURE_ACTIONSW` buffer whose action array lies inside the buffer (`base` is its address); the flag is left false.
pub fn parse_failure_actions(bytes: &[u8], base: usize) -> Result<FailureReadback, ServiceError> {
    let malformed = ServiceError::Malformed { what: "failure action list" };
    let count = usize::try_from(u32_at(bytes, FAILURE_COUNT_OFFSET, "failure action count")?).unwrap_or(usize::MAX);
    (count <= MAX_FAILURE_ACTIONS).then_some(()).ok_or(ServiceError::Malformed {
        what: "failure action count",
    })?;
    let start = pointed_offset(bytes, FAILURE_ACTIONS_OFFSET, base, "failure actions")?;
    let actions = match (count, start) {
        (0, _) => Vec::new(),
        (_, None) => Err(malformed)?,
        (_, Some(offset)) => read_actions(bytes, offset, count)?,
    };
    Ok(FailureReadback {
        reset_seconds: u32_at(bytes, 0, "failure reset period")?,
        actions,
        on_non_crash: false,
    })
}


/// A `u32` answer (SID type, delayed start flag, non-crash flag).
pub fn parse_u32_answer(bytes: &[u8], what: &'static str) -> Result<u32, ServiceError> {
    u32_at(bytes, 0, what)
}


const HRESULT_WIN32_PREFIX: u32 = 0x8007;


const HRESULT_CODE_MASK: u32 = 0xFFFF;


const ERROR_PATH_NOT_FOUND: u32 = 3;


const ERROR_ACCESS_DENIED: u32 = 5;


const ERROR_INVALID_OWNER: u32 = 1307;


const ERROR_ALREADY_EXISTS: u32 = 183;


const ERROR_FILE_EXISTS: u32 = 80;


const ERROR_DUPLICATE_SERVICE_NAME: u32 = 1078;


const ERROR_SERVICE_EXISTS: u32 = 1073;


const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;


pub const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: u32 = 1063;


/// The Win32 code inside an `HRESULT_FROM_WIN32` value; any other value is returned whole.
pub fn win32_code(hresult: u32) -> u32 {
    if hresult >> u16::BITS == HRESULT_WIN32_PREFIX {
        hresult & HRESULT_CODE_MASK
    } else {
        hresult
    }
}


/// The error of a failed SCM call: no rights is `NotElevated`, an existing or half-deleted service `AlreadyInstalled`, anything else the code.
pub fn registration_error(operation: &'static str, code: u32) -> ServiceError {
    match code {
        ERROR_ACCESS_DENIED | ERROR_INVALID_OWNER => ServiceError::NotElevated,
        ERROR_SERVICE_EXISTS | ERROR_DUPLICATE_SERVICE_NAME | ERROR_SERVICE_MARKED_FOR_DELETE => ServiceError::AlreadyInstalled,
        _ => ServiceError::Windows { operation, code },
    }
}


/// Reads the answer of `CreateDirectoryW` (0 for success): `Ok(true)` when the directory already existed, a missing parent and no rights by name.
pub fn directory_created(path: &str, code: u32) -> Result<bool, ServiceError> {
    match code {
        0 => Ok(false),
        ERROR_ALREADY_EXISTS => Ok(true),
        ERROR_PATH_NOT_FOUND => Err(ServiceError::ParentMissing { path: path.to_string() }),
        ERROR_ACCESS_DENIED | ERROR_INVALID_OWNER => Err(ServiceError::NotElevated),
        _ => Err(ServiceError::Windows {
            operation: "CreateDirectoryW",
            code,
        }),
    }
}


/// The error of a refused directory judge: an existing directory is `ExistingRefused` (never fixed), a new one keeps the judge's own error.
pub fn judge_failure(existing: bool, path: &str, error: DirAclError) -> ServiceError {
    if existing {
        ServiceError::ExistingRefused {
            path: path.to_string(),
            reason: error.to_string().replace(&format!("{path}\\{PROBE_FILE_NAME}"), path),
        }
    } else {
        ServiceError::Judge(error)
    }
}


/// The error of a refused executable.
pub fn binary_refused(path: &str, error: &DirAclError) -> ServiceError {
    ServiceError::BinaryRefused {
        path: path.to_string(),
        reason: error.to_string(),
    }
}


/// The most bytes read from the source or an existing target when comparing executables (64 MiB).
pub const MAX_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;


/// Whether a `CreateFileW` `CREATE_NEW` failure means the target already exists.
pub fn target_exists(code: u32) -> bool {
    code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS
}


/// The SHA-256 of `bytes`.
pub fn executable_digest(bytes: &[u8]) -> Sha256Digest {
    Sha256::digest(bytes).into()
}


/// An existing target is reused only when its bytes (read through the judged handle) have the source's SHA-256; anything else is `BinaryRefused`.
pub fn check_reuse(path: &str, source_bytes: &[u8], existing_bytes: &[u8]) -> Result<(), ServiceError> {
    if executable_digest(source_bytes) == executable_digest(existing_bytes) {
        Ok(())
    } else {
        Err(ServiceError::BinaryRefused {
            path: path.to_string(),
            reason: "exists with other content; remove it by hand".to_string(),
        })
    }
}
