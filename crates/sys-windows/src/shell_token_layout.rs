use crate::descriptor::{sid_from_token_user, sid_to_string};
use crate::shell_token_types::{GroupEntry, ShellTokenError};


pub const MAX_TOKEN_ENTRIES: usize = 1_024;


const POINTER_BYTES: usize = std::mem::size_of::<usize>();


const GROUP_STRIDE: usize = POINTER_BYTES * TWO_FIELDS;


const PRIVILEGE_STRIDE: usize = 12;


const COUNT_BYTES: usize = 4;


const WORD_BITS: u32 = 32;


fn bytes_at<const LENGTH: usize>(bytes: &[u8], offset: usize) -> Option<[u8; LENGTH]> {
    bytes.get(offset..)?.get(..LENGTH)?.try_into().ok()
}


fn count_of(buffer: &[u8]) -> Result<usize, ShellTokenError> {
    let count = bytes_at::<COUNT_BYTES>(buffer, 0)
        .map(u32::from_le_bytes)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(ShellTokenError::Malformed("truncated count"))?;
    (count <= MAX_TOKEN_ENTRIES)
        .then_some(count)
        .ok_or(ShellTokenError::Malformed("too many entries"))
}


/// The entries of a `TOKEN_GROUPS` buffer whose SID pointers point inside the buffer; `base` is the address of the buffer.
pub fn parse_group_list(buffer: &[u8], base: usize) -> Result<Vec<GroupEntry>, ShellTokenError> {
    let count = count_of(buffer)?;
    (0..count)
        .map(|i| {
            let start = POINTER_BYTES + i * GROUP_STRIDE;
            let pointer = bytes_at::<POINTER_BYTES>(buffer, start)
                .map(usize::from_le_bytes)
                .ok_or(ShellTokenError::Malformed("truncated group entry"))?;
            let attributes = bytes_at::<COUNT_BYTES>(buffer, start + POINTER_BYTES)
                .map(u32::from_le_bytes)
                .ok_or(ShellTokenError::Malformed("truncated group attributes"))?;
            let sid_bytes = pointer
                .checked_sub(base)
                .and_then(|offset| buffer.get(offset..))
                .ok_or(ShellTokenError::Malformed("group SID outside its buffer"))?;
            Ok(GroupEntry {
                sid: sid_to_string(sid_bytes)?,
                attributes,
            })
        })
        .collect()
}


/// The LUIDs of a `TOKEN_PRIVILEGES` buffer, each as one 64-bit value (high part above the low part).
pub fn parse_privileges(buffer: &[u8]) -> Result<Vec<u64>, ShellTokenError> {
    let count = count_of(buffer)?;
    (0..count)
        .map(|i| {
            let start = COUNT_BYTES + i * PRIVILEGE_STRIDE;
            let low = bytes_at::<COUNT_BYTES>(buffer, start).map(u32::from_le_bytes);
            let high = bytes_at::<COUNT_BYTES>(buffer, start + COUNT_BYTES).map(u32::from_le_bytes);
            low.zip(high)
                .map(|(low_part, high_part)| (u64::from(high_part) << WORD_BITS) | u64::from(low_part))
                .ok_or(ShellTokenError::Malformed("truncated privilege entry"))
        })
        .collect()
}


/// The SID string of a `TOKEN_OWNER` or `TOKEN_USER` buffer whose first field points inside the buffer.
pub fn parse_single_sid(buffer: &[u8], base: usize) -> Result<String, ShellTokenError> {
    Ok(sid_from_token_user(buffer, base)?)
}


/// A 32-bit field of a fixed-size token answer.
pub fn parse_u32(buffer: &[u8]) -> Result<u32, ShellTokenError> {
    bytes_at::<COUNT_BYTES>(buffer, 0)
        .map(u32::from_le_bytes)
        .ok_or(ShellTokenError::Malformed("truncated value"))
}


/// The entry count of a `TOKEN_GROUPS`-shaped answer (restricting SIDs, capabilities, device groups).
pub fn parse_list_count(buffer: &[u8]) -> Result<usize, ShellTokenError> {
    count_of(buffer)
}


const S4U_TYPE: i32 = 12;


const S4U_HEADER_BYTES: usize = 8;


const S4U_FLAGS: u32 = 0;


const TWO_FIELDS: usize = 2;


const UNICODE_STRING_BYTES: usize = POINTER_BYTES * TWO_FIELDS;


const UNIT_BYTES: usize = 2;


fn wide_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}


fn unicode_string(length: usize, address: usize) -> Result<Vec<u8>, ShellTokenError> {
    let size = u16::try_from(length).map_err(|_| ShellTokenError::NameTooLong)?;
    let maximum = u16::try_from(length + UNIT_BYTES).map_err(|_| ShellTokenError::NameTooLong)?;
    let padding = POINTER_BYTES - UNIT_BYTES * TWO_FIELDS;
    Ok(size
        .to_le_bytes()
        .into_iter()
        .chain(maximum.to_le_bytes())
        .chain(std::iter::repeat_n(0, padding))
        .chain(address.to_le_bytes())
        .collect())
}


/// An `MSV1_0_S4U_LOGON` submission in one buffer that will live at `base`: header, then both UTF-16 names, string pointers absolute.
pub fn s4u_submission(base: usize, user: &str, domain: &str) -> Result<Vec<u8>, ShellTokenError> {
    let user_bytes = wide_bytes(user);
    let domain_bytes = wide_bytes(domain);
    let user_at = S4U_HEADER_BYTES + UNICODE_STRING_BYTES * TWO_FIELDS;
    let domain_at = user_at + user_bytes.len() + UNIT_BYTES;
    let header = S4U_TYPE
        .to_le_bytes()
        .into_iter()
        .chain(S4U_FLAGS.to_le_bytes())
        .chain(unicode_string(user_bytes.len(), base + user_at)?)
        .chain(unicode_string(domain_bytes.len(), base + domain_at)?);
    Ok(header
        .chain(user_bytes)
        .chain([0; UNIT_BYTES])
        .chain(domain_bytes)
        .chain([0; UNIT_BYTES])
        .collect())
}
