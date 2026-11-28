use crate::sysmon_layout::windows_failure;
use crate::types::{BoundedError, EnumStep, NativeMachine, RefusedEntry, RegistryPass, ServiceState, StartType, SysmonReadError};


/// The unit of a UTF-16 length in a `TooLarge` error.
pub const UNIT_UTF16: &str = "UTF-16 units";


/// The unit of a byte length in a `TooLarge` error.
pub const UNIT_BYTES: &str = "bytes";


/// Win32 `ERROR_SUCCESS`.
pub const WIN32_SUCCESS: u32 = 0;


/// Win32 `ERROR_MORE_DATA`: the buffer was too small for an entry that grew after its size query.
pub const WIN32_MORE_DATA: u32 = 234;


/// Win32 `ERROR_NO_MORE_ITEMS`: the enumeration is over.
pub const WIN32_NO_MORE_ITEMS: u32 = 259;


/// Full passes tried over one key before it is reported as `Changing`.
pub const MAX_REGISTRY_ATTEMPTS: usize = 4;


/// Values one key read may hold; more is `TooMany`, never a cut list.
pub const MAX_REGISTRY_VALUES: usize = 64;


/// UTF-16 units of one value name.
pub const MAX_VALUE_NAME_UNITS: usize = 256;


/// Bytes of one value (1 MiB); the compiled Sysmon `Rules` blob is far below it (measured live).
pub const MAX_VALUE_BYTES: usize = 1_048_576;


/// Subkeys one key read may list.
pub const MAX_SUBKEYS: usize = 64;


/// UTF-16 units of one subkey name.
pub const MAX_SUBKEY_NAME_UNITS: usize = 256;


/// UTF-16 units of a key path below `HKEY_LOCAL_MACHINE`.
pub const MAX_KEY_PATH_UNITS: usize = 512;


/// UTF-16 units of a service name (the SCM limit).
pub const MAX_SERVICE_NAME_UNITS: usize = 256;


/// UTF-16 units of an `ImagePath` (the registry value limit of the SCM).
pub const MAX_IMAGE_PATH_UNITS: usize = 32_768;


/// Bytes of a key security descriptor (the largest descriptor Windows writes).
pub const MAX_DESCRIPTOR_BYTES: usize = 65_536;


/// Volumes listed.
pub const MAX_VOLUMES: usize = 64;


/// Mount points listed per volume.
pub const MAX_MOUNT_POINTS: usize = 32;


/// Instances listed per minifilter.
pub const MAX_FILTER_INSTANCES: usize = 128;


/// Loaded minifilters listed.
pub const MAX_LOADED_FILTERS: usize = 128;


/// UTF-16 units of a minifilter, instance or device name.
pub const MAX_FILTER_NAME_UNITS: usize = 256;


/// UTF-16 units of an altitude string.
pub const MAX_ALTITUDE_UNITS: usize = 64;


/// `DRIVE_FIXED` of `GetDriveTypeW`.
pub const DRIVE_FIXED: u32 = 3;


const STATE_STOPPED: u32 = 1;


const STATE_START_PENDING: u32 = 2;


const STATE_STOP_PENDING: u32 = 3;


const STATE_RUNNING: u32 = 4;


const STATE_CONTINUE_PENDING: u32 = 5;


const STATE_PAUSE_PENDING: u32 = 6;


const STATE_PAUSED: u32 = 7;


const START_BOOT: u32 = 0;


const START_SYSTEM: u32 = 1;


const START_AUTO: u32 = 2;


const START_DEMAND: u32 = 3;


const START_DISABLED: u32 = 4;


const MACHINE_I386: u16 = 0x014c;


const MACHINE_AMD64: u16 = 0x8664;


const MACHINE_ARM64: u16 = 0xaa64;


const VOLUME_PREFIX: &str = "Volume{";


fn is_name_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-')
}


fn is_path_char(character: char) -> bool {
    is_name_char(character) || matches!(character, ' ' | '\\')
}


/// A service name: 1 to `MAX_SERVICE_NAME_UNITS` ASCII letters, digits, `_`, `.` or `-`, never a leading `-`.
pub fn check_service_name(name: &str) -> Result<(), SysmonReadError> {
    let fits = !name.is_empty() && name.len() <= MAX_SERVICE_NAME_UNITS && !name.starts_with('-') && name.chars().all(is_name_char);
    fits.then_some(()).ok_or(SysmonReadError::BadName { what: "service name" })
}


/// A key path below `HKEY_LOCAL_MACHINE`: ASCII letters, digits, `_.- ` and `\`, no empty part, no `.` or `..` part, no leading `-` in a part.
pub fn check_key_path(path: &str) -> Result<(), SysmonReadError> {
    let parts_ok = path
        .split('\\')
        .all(|part| !part.is_empty() && part != "." && part != ".." && !part.starts_with('-') && !part.starts_with(' '));
    let fits = path.len() <= MAX_KEY_PATH_UNITS && path.chars().all(is_path_char) && parts_ok;
    fits.then_some(()).ok_or(SysmonReadError::BadName { what: "key path" })
}


/// Refuses a count over its cap by name.
pub fn check_count(count: usize, max: usize, what: &'static str) -> Result<(), SysmonReadError> {
    (count <= max).then_some(()).ok_or(SysmonReadError::TooMany { what, max })
}


/// Refuses a size in units or bytes over its cap by name.
pub fn check_size(size: usize, max: usize, what: &'static str, unit: &'static str) -> Result<(), SysmonReadError> {
    (size <= max).then_some(()).ok_or(SysmonReadError::TooLarge { what, max, unit })
}


/// Collects at most `max` items; one more is `TooMany` and the first item error is returned as it is.
pub fn collect_bounded<Item>(
    items: impl Iterator<Item = Result<Item, SysmonReadError>>,
    max: usize,
    what: &'static str,
) -> Result<Vec<Item>, SysmonReadError> {
    let collected = items.take(max.saturating_add(1)).collect::<Result<Vec<Item>, SysmonReadError>>()?;
    check_count(collected.len(), max, what)?;
    Ok(collected)
}


/// Text from a buffer whose API documents a NUL terminator, up to the first NUL, bounded; unpaired surrogates are `BadText`.
pub fn utf16_text(units: &[u16], max_units: usize, what: &'static str) -> Result<String, SysmonReadError> {
    let text_units = units.iter().copied().take_while(|unit| *unit != 0).collect::<Vec<u16>>();
    check_size(text_units.len(), max_units, what, UNIT_UTF16)?;
    String::from_utf16(&text_units).map_err(|_| SysmonReadError::BadText { what })
}


/// Text from a length-delimited UTF-16 buffer over its whole length, bounded; an embedded NUL or an unpaired surrogate is `BadText`, never a cut.
pub fn exact_text(units: &[u16], max_units: usize, what: &'static str) -> Result<String, SysmonReadError> {
    check_size(units.len(), max_units, what, UNIT_UTF16)?;
    let clean = !units.contains(&0);
    clean.then_some(()).ok_or(SysmonReadError::BadText { what })?;
    String::from_utf16(units).map_err(|_| SysmonReadError::BadText { what })
}


/// A length-delimited entry name, or the refusal of that entry alone (named, with its enumeration index).
pub fn entry_text(units: &[u16], max_units: usize, what: &'static str, index: u32) -> Result<String, RefusedEntry> {
    exact_text(units, max_units, what).map_err(|_| RefusedEntry { what, index })
}


/// Splits enumerated entries into the accepted ones and the refused ones, each in enumeration order.
pub fn split_entries<Item>(entries: Vec<Result<Item, RefusedEntry>>) -> (Vec<Item>, Vec<RefusedEntry>) {
    entries.into_iter().fold((Vec::new(), Vec::new()), |(mut accepted, mut refused), entry| {
        match entry {
            Ok(item) => accepted.push(item),
            Err(entry_refusal) => refused.push(entry_refusal),
        }
        (accepted, refused)
    })
}


/// A pass that found a value or name grown after its size query is a changed read (`None`); any other error ends the read.
fn absorb_growth(pass: Result<RegistryPass, SysmonReadError>) -> Result<Option<RegistryPass>, SysmonReadError> {
    match pass {
        Ok(read) => Ok(Some(read)),
        Err(SysmonReadError::Grew { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}


/// One consistent pass: the key time is the same before and after the values were read and a second full pass gives the same bytes.
fn attempt(read_pass: &mut dyn FnMut() -> Result<RegistryPass, SysmonReadError>) -> Result<Option<RegistryPass>, SysmonReadError> {
    let first = absorb_growth(read_pass())?;
    let steady = first.filter(|pass| pass.before == pass.after);
    let accepted = match steady {
        Some(pass) => absorb_growth(read_pass())?.filter(|second| *second == pass).map(|_| pass),
        None => None,
    };
    Ok(accepted)
}


/// Accepts a pass only when `LastWriteTime` held still around it and a second pass is equal; up to `MAX_REGISTRY_ATTEMPTS`, then `Changing`.
pub fn settle(read_pass: &mut dyn FnMut() -> Result<RegistryPass, SysmonReadError>) -> Result<RegistryPass, SysmonReadError> {
    (0..MAX_REGISTRY_ATTEMPTS)
        .find_map(|_| attempt(&mut *read_pass).transpose())
        .unwrap_or(Err(SysmonReadError::Changing {
            attempts: MAX_REGISTRY_ATTEMPTS,
        }))
}


/// The `QueryDosDeviceW` name (`Volume{guid}`) of a volume GUID path (`\\?\Volume{guid}\`).
pub fn volume_dos_name(guid_path: &str) -> Result<String, SysmonReadError> {
    let inner = guid_path.strip_prefix("\\\\?\\").and_then(|rest| rest.strip_suffix('\\'));
    let named = inner.filter(|name| name.starts_with(VOLUME_PREFIX) && name.ends_with('}') && name.chars().all(is_guid_char));
    named.map(str::to_owned).ok_or(SysmonReadError::BadName { what: "volume path" })
}


fn is_guid_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '{' | '}' | '-')
}


/// Whether `GetDriveTypeW` answered `DRIVE_FIXED`.
pub fn is_fixed_drive(drive_type: u32) -> bool {
    drive_type == DRIVE_FIXED
}


/// The native machine of an `IMAGE_FILE_MACHINE_*` code.
pub fn machine_from_code(code: u16) -> NativeMachine {
    match code {
        MACHINE_I386 => NativeMachine::X86,
        MACHINE_AMD64 => NativeMachine::Amd64,
        MACHINE_ARM64 => NativeMachine::Arm64,
        other => NativeMachine::Other(other),
    }
}


/// The service state of a `SERVICE_*` current state code.
pub fn service_state_from_code(code: u32) -> ServiceState {
    match code {
        STATE_STOPPED => ServiceState::Stopped,
        STATE_START_PENDING => ServiceState::StartPending,
        STATE_STOP_PENDING => ServiceState::StopPending,
        STATE_RUNNING => ServiceState::Running,
        STATE_CONTINUE_PENDING => ServiceState::ContinuePending,
        STATE_PAUSE_PENDING => ServiceState::PausePending,
        STATE_PAUSED => ServiceState::Paused,
        other => ServiceState::Other(other),
    }
}


/// The start type of a `SERVICE_*_START` code.
pub fn start_type_from_code(code: u32) -> StartType {
    match code {
        START_BOOT => StartType::Boot,
        START_SYSTEM => StartType::System,
        START_AUTO => StartType::Auto,
        START_DEMAND => StartType::Demand,
        START_DISABLED => StartType::Disabled,
        other => StartType::Other(other),
    }
}


/// The read error of a bounded worker that gave no answer.
pub fn from_bounded(error: BoundedError) -> SysmonReadError {
    match error {
        BoundedError::Timeout { millis } => SysmonReadError::Timeout { millis },
        BoundedError::WorkerFailed => SysmonReadError::WorkerFailed,
    }
}


/// The answer of one registry enumeration call: past the end, an entry, `Grew` (named `grew_what`) when it outgrew its buffer after the size query, else the Win32 failure.
pub fn enum_step(code: u32, grew_what: &'static str, operation: &'static str, what: &'static str) -> Result<EnumStep, SysmonReadError> {
    match code {
        WIN32_SUCCESS => Ok(EnumStep::Entry),
        WIN32_NO_MORE_ITEMS => Ok(EnumStep::Done),
        WIN32_MORE_DATA => Err(SysmonReadError::Grew { what: grew_what }),
        other => Err(windows_failure(operation, what, other)),
    }
}
