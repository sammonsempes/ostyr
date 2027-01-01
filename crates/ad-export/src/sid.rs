//! The strict binary `objectSid` decoder: the text form is never accepted, an LDAP server always returns the binary one.


pub const SID_REVISION: u8 = 1;


pub const MAX_SUB_AUTHORITIES: usize = 15;


pub const SUB_AUTHORITY_BYTES: usize = 4;


pub const AUTHORITY_BYTES: usize = 6;


pub const BITS_PER_BYTE: u32 = 8;


/// `S-1-<authority>-<sub>...` when the bytes are exactly revision 1, a count of 1 to 15 and `4 * count` sub-authority bytes.
pub fn sid_text(bytes: &[u8]) -> Option<String> {
    match bytes {
        [SID_REVISION, count, rest @ ..] => rest
            .split_first_chunk::<AUTHORITY_BYTES>()
            .filter(|(_, subs)| (1..=MAX_SUB_AUTHORITIES).contains(&usize::from(*count)) && subs.len() == usize::from(*count) * SUB_AUTHORITY_BYTES)
            .map(|(authority, subs)| {
                let identifier = authority.iter().fold(u64::MIN, |total, byte| (total << BITS_PER_BYTE) | u64::from(*byte));
                subs.as_chunks::<SUB_AUTHORITY_BYTES>()
                    .0
                    .iter()
                    .fold(format!("S-1-{identifier}"), |text, chunk| {
                        format!("{text}-{}", u32::from_le_bytes(*chunk))
                    })
            }),
        _ => None,
    }
}
