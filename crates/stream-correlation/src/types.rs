use crate::selection::FieldTest;
use crate::window::Hit;
use std::collections::BTreeMap;


pub type RuleTexts = BTreeMap<String, String>;


pub type HitPick = fn(&Hit) -> Option<&str>;


pub type GroupMap = BTreeMap<String, Vec<Hit>>;


pub type Selection = Vec<Vec<FieldTest>>;


pub type SelectionResults = BTreeMap<String, bool>;


#[cfg(unix)]
pub type PackDir = std::os::fd::OwnedFd;


#[cfg(not(unix))]
#[derive(Debug)]
pub struct PackDir;


pub type PackFiles = BTreeMap<String, Vec<u8>>;
