use crate::entry::{Slot, Value};
use crate::request::Request;
use core_config::error::ConfigError;
use std::collections::BTreeMap;


pub type CheckResult = Result<(), ConfigError>;


pub type SerializeFn = fn(&Request) -> serde_json::Result<Vec<u8>>;


/// `Some(None)` is a JSON `null` (the entry is unreadable, loudly), `None` leaves the attribute out.
pub type Scalar<'a> = Option<Option<Value<'a>>>;


pub type Strings<'a> = Option<Option<Vec<Option<&'a str>>>>;


/// The attributes as they come off the wire: a name and its values, in order, duplicates kept.
pub type Attribute<'a> = (&'a [u8], Vec<&'a [u8]>);


pub type Slots<'a> = BTreeMap<&'static str, Slot<'a>>;


pub type Convert = for<'a> fn(&'a [u8]) -> Option<Value<'a>>;


/// One attribute of a wire entry, owned: the name and its values.
pub type OwnedAttribute = (Vec<u8>, Vec<Vec<u8>>);
