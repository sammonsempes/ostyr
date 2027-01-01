//! One directory entry as the JSON object `ad-posture` reads: bytes in, `serde_json` out, nothing filtered and nothing replaced.
use crate::sid::sid_text;
use crate::types::{Attribute, Convert, Scalar, Slots, Strings};
use serde::Serialize;
use std::io::Write;
use std::str::from_utf8;


pub const MAX_DECIMAL_DIGITS: usize = 20;


pub const OPTION_SEPARATOR: u8 = b';';


pub const ATTRIBUTE_ACCOUNT: &str = "sAMAccountName";


pub const ATTRIBUTE_UAC: &str = "userAccountControl";


pub const ATTRIBUTE_CLASSES: &str = "objectClass";


pub const ATTRIBUTE_SPNS: &str = "servicePrincipalName";


pub const ATTRIBUTE_MEMBER_OF: &str = "memberOf";


pub const ATTRIBUTE_PWD_LAST_SET: &str = "pwdLastSet";


pub const ATTRIBUTE_LAST_LOGON: &str = "lastLogonTimestamp";


pub const ATTRIBUTE_SID: &str = "objectSid";


pub const ATTRIBUTES: [&str; 8] = [
    ATTRIBUTE_CLASSES,
    ATTRIBUTE_ACCOUNT,
    ATTRIBUTE_UAC,
    ATTRIBUTE_SPNS,
    ATTRIBUTE_MEMBER_OF,
    ATTRIBUTE_PWD_LAST_SET,
    ATTRIBUTE_LAST_LOGON,
    ATTRIBUTE_SID,
];


/// One scalar written as a JSON string or number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Value<'a> {
    Text(&'a str),
    Number(u64),
    Sid(String),
}


#[derive(Debug, PartialEq, Serialize)]
pub struct EntryJson<'a> {
    #[serde(rename = "distinguishedName")]
    pub dn: Option<&'a str>,
    #[serde(rename = "objectClass", skip_serializing_if = "Option::is_none")]
    pub classes: Strings<'a>,
    #[serde(rename = "sAMAccountName", skip_serializing_if = "Option::is_none")]
    pub account: Scalar<'a>,
    #[serde(rename = "userAccountControl", skip_serializing_if = "Option::is_none")]
    pub uac: Scalar<'a>,
    #[serde(rename = "servicePrincipalName", skip_serializing_if = "Option::is_none")]
    pub spns: Strings<'a>,
    #[serde(rename = "memberOf", skip_serializing_if = "Option::is_none")]
    pub member_of: Strings<'a>,
    #[serde(rename = "pwdLastSet", skip_serializing_if = "Option::is_none")]
    pub pwd_last_set: Scalar<'a>,
    #[serde(rename = "lastLogonTimestamp", skip_serializing_if = "Option::is_none")]
    pub last_logon: Scalar<'a>,
    #[serde(rename = "objectSid", skip_serializing_if = "Option::is_none")]
    pub sid: Scalar<'a>,
}


/// What the mapping refused or dropped, for the round log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub null_values: usize,
    pub extra_values: usize,
    pub option_attributes: usize,
    pub duplicate_attributes: usize,
    pub dropped_attributes: usize,
}


#[derive(Debug, PartialEq)]
pub struct Mapped<'a> {
    pub entry: EntryJson<'a>,
    pub counts: Counts,
}


#[derive(Debug)]
pub enum Slot<'a> {
    Values(&'a [&'a [u8]]),
    Null,
}


pub fn field_of(name: &[u8]) -> Option<&'static str> {
    ATTRIBUTES.iter().copied().find(|field| field.as_bytes().eq_ignore_ascii_case(name))
}


/// A name cut at its first `;`: the base name and whether an option followed (`memberOf;range=0-1499`).
pub fn split_option(name: &[u8]) -> (&[u8], bool) {
    let base = name.split(|byte| *byte == OPTION_SEPARATOR).next().unwrap_or(name);
    (base, base.len() != name.len())
}


pub fn place<'a>(state: (Slots<'a>, Counts), attribute: &'a Attribute<'a>) -> (Slots<'a>, Counts) {
    let (mut slots, mut counts) = state;
    let (base, option) = split_option(attribute.0);
    match field_of(base) {
        None => counts.dropped_attributes += 1,
        Some(field) => {
            let seen = slots.contains_key(field);
            counts.duplicate_attributes += usize::from(seen);
            counts.option_attributes += usize::from(option);
            let slot = if option || seen {
                Slot::Null
            } else {
                Slot::Values(attribute.1.as_slice())
            };
            slots.insert(field, slot);
        }
    }
    (slots, counts)
}


pub fn text_value(bytes: &[u8]) -> Option<Value<'_>> {
    from_utf8(bytes).ok().map(Value::Text)
}


/// 1 to 20 ASCII digits that fit a `u64`; a sign, a space, a hex digit or an empty value is refused.
pub fn decimal_of(bytes: &[u8]) -> Option<u64> {
    let digits = !bytes.is_empty() && bytes.len() <= MAX_DECIMAL_DIGITS && bytes.iter().all(u8::is_ascii_digit);
    digits.then(|| from_utf8(bytes).ok().and_then(|text| text.parse().ok())).flatten()
}


pub fn number_value(bytes: &[u8]) -> Option<Value<'_>> {
    decimal_of(bytes).map(Value::Number)
}


pub fn uac_value(bytes: &[u8]) -> Option<Value<'_>> {
    decimal_of(bytes)
        .and_then(|number| u32::try_from(number).ok())
        .map(|number| Value::Number(u64::from(number)))
}


pub fn sid_value(bytes: &[u8]) -> Option<Value<'_>> {
    sid_text(bytes).map(Value::Sid)
}


/// A single-valued attribute: two values or more are a `null` (never the first, never the last), a refused value is a `null`.
pub fn single<'a>(slot: Option<&Slot<'a>>, counts: &mut Counts, convert: Convert) -> Scalar<'a> {
    match slot {
        None => None,
        Some(Slot::Null) => Some(None),
        Some(Slot::Values(values)) => match values {
            [] => None,
            [only] => {
                let converted = convert(only);
                counts.null_values += usize::from(converted.is_none());
                Some(converted)
            }
            _ => {
                counts.extra_values += 1;
                Some(None)
            }
        },
    }
}


/// A multi-valued attribute: always an array, an element that is not UTF-8 is a `null` element.
pub fn multi<'a>(slot: Option<&Slot<'a>>, counts: &mut Counts) -> Strings<'a> {
    match slot {
        None => None,
        Some(Slot::Null) => Some(None),
        Some(Slot::Values([])) => None,
        Some(Slot::Values(values)) => {
            let items: Vec<Option<&str>> = values.iter().map(|value| from_utf8(value).ok()).collect();
            counts.null_values += items.iter().filter(|item| item.is_none()).count();
            Some(Some(items))
        }
    }
}


/// The DN is the LDAP object name only; a `distinguishedName` attribute is dropped and counted like any unlisted name.
pub fn entry_json<'a>(dn: &'a [u8], attributes: &'a [Attribute<'a>]) -> Mapped<'a> {
    let (slots, mut counts) = attributes.iter().fold((Slots::new(), Counts::default()), place);
    let dn_text = from_utf8(dn).ok();
    counts.null_values += usize::from(dn_text.is_none());
    let entry = EntryJson {
        dn: dn_text,
        classes: multi(slots.get(ATTRIBUTE_CLASSES), &mut counts),
        account: single(slots.get(ATTRIBUTE_ACCOUNT), &mut counts, text_value),
        uac: single(slots.get(ATTRIBUTE_UAC), &mut counts, uac_value),
        spns: multi(slots.get(ATTRIBUTE_SPNS), &mut counts),
        member_of: multi(slots.get(ATTRIBUTE_MEMBER_OF), &mut counts),
        pwd_last_set: single(slots.get(ATTRIBUTE_PWD_LAST_SET), &mut counts, number_value),
        last_logon: single(slots.get(ATTRIBUTE_LAST_LOGON), &mut counts, number_value),
        sid: single(slots.get(ATTRIBUTE_SID), &mut counts, sid_value),
    };
    Mapped { entry, counts }
}


/// Streams the entry as JSON into `out`: at most six output bytes per input byte, never built as one string.
pub fn write_entry<Output: Write>(out: Output, entry: &EntryJson<'_>) -> serde_json::Result<()> {
    serde_json::to_writer(out, entry)
}
