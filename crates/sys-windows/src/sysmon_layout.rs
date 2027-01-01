use crate::sysmon_read::{
    check_size, collect_bounded, exact_text, split_entries, utf16_text, MAX_ALTITUDE_UNITS, MAX_FILTER_NAME_UNITS, MAX_IMAGE_PATH_UNITS,
    MAX_MOUNT_POINTS, UNIT_UTF16,
};
use crate::types::{FilterInstance, LoadedFilter, RefusedEntry, SysmonReadError};


const U16_BYTES: usize = std::mem::size_of::<u16>();


const U32_BYTES: usize = std::mem::size_of::<u32>();


const POINTER_BYTES: usize = std::mem::size_of::<usize>();


const FILTER_IS_MINIFILTER: u32 = 1;


const FILTER_FLAGS_OFFSET: usize = 4;


const FILTER_INSTANCES_OFFSET: usize = 16;


const FILTER_NAME_LENGTH_OFFSET: usize = 20;


const FILTER_NAME_OFFSET_OFFSET: usize = 22;


const FILTER_ALTITUDE_LENGTH_OFFSET: usize = 24;


const FILTER_ALTITUDE_OFFSET_OFFSET: usize = 26;


const INSTANCE_NAME_LENGTH_OFFSET: usize = 20;


const INSTANCE_NAME_OFFSET_OFFSET: usize = 22;


const INSTANCE_ALTITUDE_LENGTH_OFFSET: usize = 24;


const INSTANCE_ALTITUDE_OFFSET_OFFSET: usize = 26;


const INSTANCE_VOLUME_LENGTH_OFFSET: usize = 28;


const INSTANCE_VOLUME_OFFSET_OFFSET: usize = 30;


const INSTANCE_FILTER_LENGTH_OFFSET: usize = 32;


const INSTANCE_FILTER_OFFSET_OFFSET: usize = 34;


const STATUS_STATE_OFFSET: usize = 4;


const CONFIG_START_OFFSET: usize = 4;


const CONFIG_PATH_OFFSET: usize = (3 * U32_BYTES).next_multiple_of(POINTER_BYTES);


const ERROR_FILE_NOT_FOUND: u32 = 2;


const ERROR_PATH_NOT_FOUND: u32 = 3;


const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;


const ERROR_FLT_FILTER_NOT_FOUND: u32 = 0x801f_0013;


const HRESULT_FACILITY_MASK: u32 = 0xffff_0000;


const HRESULT_FACILITY_WIN32: u32 = 0x8007_0000;


const WIN32_CODE_MASK: u32 = 0xffff;


fn array_at<const LENGTH: usize>(bytes: &[u8], offset: usize) -> Option<[u8; LENGTH]> {
    bytes.get(offset..)?.get(..LENGTH)?.try_into().ok()
}


fn u16_at(bytes: &[u8], offset: usize, what: &'static str) -> Result<usize, SysmonReadError> {
    array_at::<U16_BYTES>(bytes, offset)
        .map(|field| usize::from(u16::from_le_bytes(field)))
        .ok_or(SysmonReadError::Malformed { what })
}


fn u32_at(bytes: &[u8], offset: usize, what: &'static str) -> Result<u32, SysmonReadError> {
    array_at::<U32_BYTES>(bytes, offset)
        .map(u32::from_le_bytes)
        .ok_or(SysmonReadError::Malformed { what })
}


/// A UTF-16LE string of `length` bytes at `offset` of `bytes`, bounded; an even length inside the buffer is required.
fn text_at(bytes: &[u8], offset: usize, length: usize, max_units: usize, what: &'static str) -> Result<String, SysmonReadError> {
    check_size(length / U16_BYTES, max_units, what, UNIT_UTF16)?;
    let end = offset.saturating_add(length);
    let raw = bytes
        .get(offset..end)
        .filter(|_| length.is_multiple_of(U16_BYTES))
        .ok_or(SysmonReadError::Malformed { what })?;
    let units = (0..length / U16_BYTES)
        .map(|index| u16::from_le_bytes(std::array::from_fn(|byte| raw.get(index * U16_BYTES + byte).copied().unwrap_or(0))))
        .collect::<Vec<u16>>();
    exact_text(&units, max_units, what)
}


fn field_text(bytes: &[u8], length_at: usize, offset_at: usize, max_units: usize, what: &'static str) -> Result<String, SysmonReadError> {
    let length = u16_at(bytes, length_at, what)?;
    let offset = u16_at(bytes, offset_at, what)?;
    text_at(bytes, offset, length, max_units, what)
}


/// A bad-text entry (an embedded NUL or invalid UTF-16 in a name) refused alone with its index; any other parse failure ends the list.
fn refuse_bad_text<Item>(parsed: Result<Option<Item>, SysmonReadError>, index: u32) -> Result<Option<Result<Item, RefusedEntry>>, SysmonReadError> {
    match parsed {
        Ok(entry) => Ok(entry.map(Ok)),
        Err(SysmonReadError::BadText { what }) => Ok(Some(Err(RefusedEntry { what, index }))),
        Err(other) => Err(other),
    }
}


/// Parses every enumerated entry (legacy ones skipped): an entry whose text is bad is returned as a refused entry with its enumeration index, the rest stay listed.
pub fn parse_list<Item>(
    entries: &[Vec<u8>],
    parse: fn(&[u8]) -> Result<Option<Item>, SysmonReadError>,
) -> Result<(Vec<Item>, Vec<RefusedEntry>), SysmonReadError> {
    let parsed = entries
        .iter()
        .zip(0u32..)
        .map(|(entry, index)| refuse_bad_text(parse(entry), index))
        .collect::<Result<Vec<Option<Result<Item, RefusedEntry>>>, SysmonReadError>>()?;
    Ok(split_entries(parsed.into_iter().flatten().collect()))
}


/// A minifilter entry of `FilterFindFirst` or `FilterFindNext` with `FilterAggregateStandardInformation`; a legacy filter is `None`.
pub fn parse_filter_entry(bytes: &[u8]) -> Result<Option<LoadedFilter>, SysmonReadError> {
    let flags = u32_at(bytes, FILTER_FLAGS_OFFSET, "filter flags")?;
    let minifilter = flags & FILTER_IS_MINIFILTER != 0;
    let instances = u32_at(bytes, FILTER_INSTANCES_OFFSET, "filter instances")?;
    let parsed = if minifilter {
        Some(LoadedFilter {
            name: field_text(
                bytes,
                FILTER_NAME_LENGTH_OFFSET,
                FILTER_NAME_OFFSET_OFFSET,
                MAX_FILTER_NAME_UNITS,
                "filter name",
            )?,
            altitude: field_text(
                bytes,
                FILTER_ALTITUDE_LENGTH_OFFSET,
                FILTER_ALTITUDE_OFFSET_OFFSET,
                MAX_ALTITUDE_UNITS,
                "filter altitude",
            )?,
            instances,
        })
    } else {
        None
    };
    Ok(parsed)
}


/// A minifilter instance entry of `FilterInstanceFindFirst` or `FilterInstanceFindNext` with `InstanceAggregateStandardInformation`; legacy is `None`.
pub fn parse_instance_entry(bytes: &[u8]) -> Result<Option<FilterInstance>, SysmonReadError> {
    let flags = u32_at(bytes, FILTER_FLAGS_OFFSET, "instance flags")?;
    let parsed = if flags & FILTER_IS_MINIFILTER != 0 {
        Some(FilterInstance {
            filter: field_text(
                bytes,
                INSTANCE_FILTER_LENGTH_OFFSET,
                INSTANCE_FILTER_OFFSET_OFFSET,
                MAX_FILTER_NAME_UNITS,
                "instance filter",
            )?,
            instance: field_text(
                bytes,
                INSTANCE_NAME_LENGTH_OFFSET,
                INSTANCE_NAME_OFFSET_OFFSET,
                MAX_FILTER_NAME_UNITS,
                "instance name",
            )?,
            altitude: field_text(
                bytes,
                INSTANCE_ALTITUDE_LENGTH_OFFSET,
                INSTANCE_ALTITUDE_OFFSET_OFFSET,
                MAX_ALTITUDE_UNITS,
                "instance altitude",
            )?,
            volume_device: field_text(
                bytes,
                INSTANCE_VOLUME_LENGTH_OFFSET,
                INSTANCE_VOLUME_OFFSET_OFFSET,
                MAX_FILTER_NAME_UNITS,
                "instance volume",
            )?,
        })
    } else {
        None
    };
    Ok(parsed)
}


/// The current state code of a `SERVICE_STATUS_PROCESS` answer.
pub fn status_state(bytes: &[u8]) -> Result<u32, SysmonReadError> {
    u32_at(bytes, STATUS_STATE_OFFSET, "service status")
}


/// Service type, start type and raw `ImagePath` of a `QUERY_SERVICE_CONFIGW` buffer whose path pointer points inside the buffer; `base` is its address.
pub fn parse_service_config(bytes: &[u8], base: usize) -> Result<(u32, u32, String), SysmonReadError> {
    let service_type = u32_at(bytes, 0, "service type")?;
    let start_type = u32_at(bytes, CONFIG_START_OFFSET, "service start type")?;
    let pointer = array_at::<POINTER_BYTES>(bytes, CONFIG_PATH_OFFSET).map(usize::from_le_bytes);
    let start = pointer
        .and_then(|address| address.checked_sub(base))
        .ok_or(SysmonReadError::Malformed { what: "image path pointer" })?;
    let tail = bytes.get(start..).ok_or(SysmonReadError::Malformed { what: "image path pointer" })?;
    let units = tail
        .as_chunks::<U16_BYTES>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take(MAX_IMAGE_PATH_UNITS + 1)
        .collect::<Vec<u16>>();
    let image_path = utf16_text(&units, MAX_IMAGE_PATH_UNITS, "image path")?;
    Ok((service_type, start_type, image_path))
}


/// The strings of a double NUL terminated list (`GetVolumePathNamesForVolumeNameW`), at most `MAX_MOUNT_POINTS`.
pub fn split_multi_sz(units: &[u16], what: &'static str) -> Result<Vec<String>, SysmonReadError> {
    let parts = units.split(|unit| *unit == 0).take_while(|part| !part.is_empty());
    collect_bounded(parts.map(|part| utf16_text(part, MAX_FILTER_NAME_UNITS, what)), MAX_MOUNT_POINTS, what)
}


/// The bytes of a word buffer in memory order, so a foreign call can fill aligned storage that is read back without unsafe code.
pub fn words_to_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}


/// UTF-16 with a closing NUL.
pub fn to_wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}


/// The error of a failed Windows call: the three "does not exist" codes are `NotFound`, everything else keeps only the code.
pub fn windows_failure(operation: &'static str, what: &'static str, code: u32) -> SysmonReadError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_SERVICE_DOES_NOT_EXIST | ERROR_FLT_FILTER_NOT_FOUND => SysmonReadError::NotFound { what },
        other => SysmonReadError::Windows { operation, code: other },
    }
}


/// The Win32 code inside a Win32-facility HRESULT; any other HRESULT (the filter manager's own codes) is kept whole.
pub fn failure_code(hresult: u32) -> u32 {
    if hresult & HRESULT_FACILITY_MASK == HRESULT_FACILITY_WIN32 {
        hresult & WIN32_CODE_MASK
    } else {
        hresult
    }
}
