//! The one parser of dpkg's records, the packages a failed deployment finds half installed, and the protected ones that any deployment loses.
use crate::deploy::{check_name, dpkg_architecture, is_protected, probe, ANY_ARCHITECTURE, DPKG_QUERY_PATH, PKGNAMES_CAP_BYTES, PROTECTED_PACKAGES};
use crate::deploy_slot::DeployEnv;
use crate::types::ProtectedLevels;
use agent_command::action::valid_apt_package;
use secrecy::ExposeSecret;
use std::collections::BTreeSet;


/// One line per package: the three characters of its state, its name, its architecture.
const RECORDS_FORMAT: &str = "-f=${db:Status-Abbrev}|${Package}|${Architecture}\n";


const FIELD_MARK: char = '|';


/// The selection, the status and the error mark.
const STATE_LETTERS: usize = 3;


/// The selection of a package someone asked to remove.
const REMOVAL_LETTER: char = 'r';


/// The statuses of a package of which nothing is installed: not installed, only its configuration files.
const GONE_LETTERS: [char; 2] = ['n', 'c'];


const INSTALLED_LETTER: char = 'i';


/// The statuses of a package that works: installed, or waiting for a trigger.
const WORKING_LETTERS: [char; 3] = [INSTALLED_LETTER, 't', 'W'];


/// The statuses of a package that is there and does not work: half installed, unpacked, half configured.
const DAMAGED_LETTERS: [char; 3] = ['H', 'U', 'F'];


/// The most names a record gives; the others are counted.
pub const MAX_HALF_NAMES: usize = 5;


/// Stands for the list when nothing is named; never a valid package name.
const NO_NAME: &str = "-";


/// Says that the records could not be read; never a valid package name.
const HALF_UNREADABLE: &str = "half_installed_unreadable";


/// Stands for the lost names when the records after the install could not be read.
const LOST_UNREADABLE: &str = "protected_lost_unreadable";


/// How much of a package is on the machine, whatever was asked for it; ordered, so that a loss is a fall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Gone,
    Damaged,
    Working,
}


/// One line of dpkg's records; `value` is what the format asked for: a version or a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpkgRecord {
    pub state: String,
    pub value: String,
    pub architecture: String,
}


/// Exactly three fields, the first one of three characters.
pub fn record_of(line: &str) -> Option<DpkgRecord> {
    let fields: Vec<&str> = line.split(FIELD_MARK).collect();
    match fields.as_slice() {
        [state, value, architecture] if state.chars().count() == STATE_LETTERS => Some(DpkgRecord {
            state: (*state).to_owned(),
            value: (*value).to_owned(),
            architecture: (*architecture).to_owned(),
        }),
        _ => None,
    }
}


/// The records of the subject, or of the whole machine without one; none when a line is not a record or when there is none at all.
pub fn read_records(env: &DeployEnv, subject: &[&str]) -> Option<Vec<DpkgRecord>> {
    let arguments: Vec<&str> = ["-W", RECORDS_FORMAT].into_iter().chain(subject.iter().copied()).collect();
    probe(env, DPKG_QUERY_PATH, &arguments, PKGNAMES_CAP_BYTES)
        .filter(|step| step.exit == 0)
        .and_then(|step| String::from_utf8_lossy(step.head.expose_secret()).lines().map(record_of).collect())
        .filter(|records: &Vec<DpkgRecord>| !records.is_empty())
}


/// The second character: how far the package is installed, whatever was asked for it.
fn status_letter(record: &DpkgRecord) -> char {
    record.state.chars().nth(1).unwrap_or(' ')
}


/// Something of the package is still on the machine.
pub fn is_present(record: &DpkgRecord) -> bool {
    !GONE_LETTERS.contains(&status_letter(record))
}


/// Still there, and any later run of dpkg or apt may remove it.
pub fn is_marked(record: &DpkgRecord) -> bool {
    record.state.starts_with(REMOVAL_LETTER) && is_present(record)
}


/// The packages neither installed nor gone, the ordered one excepted: at most five checked names, and how many others there are.
pub fn half_installed_text(env: &DeployEnv, package: &str, records: Option<&[DpkgRecord]>) -> String {
    records.map_or_else(|| HALF_UNREADABLE.to_owned(), |known| name_half(env, package, known))
}


/// The names are cut before each is checked by a run of its own, so that the number of runs is bounded too.
fn name_half(env: &DeployEnv, package: &str, records: &[DpkgRecord]) -> String {
    let half: Vec<&str> = records
        .iter()
        .filter(|record| is_present(record) && status_letter(record) != INSTALLED_LETTER && record.value != package)
        .map(|record| record.value.as_str())
        .collect();
    let named: Vec<&str> = half
        .iter()
        .copied()
        .filter(|name| valid_apt_package(name))
        .take(MAX_HALF_NAMES)
        .filter(|name| check_name(env, name).is_ok())
        .collect();
    format!("half_installed={}", listed(&named, half.len()))
}


/// The names given, and how many of the `total` are not.
fn listed(named: &[&str], total: usize) -> String {
    let names = if named.is_empty() { NO_NAME.to_owned() } else { named.join(",") };
    let others = total - named.len();
    format!("{names} others={others}")
}


/// The protected packages among the records, read by the whole table and never by name; none when a status is not one dpkg has.
pub fn protected_levels(records: &[DpkgRecord]) -> Option<ProtectedLevels> {
    records
        .iter()
        .filter(|record| is_protected(&record.value))
        .map(|record| level_of(record).map(|level| (key_of(record), level)))
        .collect()
}


fn level_of(record: &DpkgRecord) -> Option<Level> {
    match status_letter(record) {
        letter if WORKING_LETTERS.contains(&letter) => Some(Level::Working),
        letter if DAMAGED_LETTERS.contains(&letter) => Some(Level::Damaged),
        letter if GONE_LETTERS.contains(&letter) => Some(Level::Gone),
        _ => None,
    }
}


/// The name and the architecture, where a package that fits every machine is one of this machine.
fn key_of(record: &DpkgRecord) -> (String, String) {
    let architecture = if record.architecture == ANY_ARCHITECTURE {
        dpkg_architecture(std::env::consts::ARCH)
    } else {
        &record.architecture
    };
    (record.value.clone(), architecture.to_owned())
}


/// The protected packages of which something is there.
pub fn protected_text(levels: &ProtectedLevels) -> String {
    let present = levels
        .iter()
        .filter(|(_key, level)| **level > Level::Gone)
        .map(|(key, _level)| key.0.as_str());
    format!("protected={}", bounded_names(&present.collect()))
}


/// The protected packages whose level fell between the two readings, none when there is no such package; a second reading that failed is a loss too.
pub fn lost_text(before: &ProtectedLevels, after: Option<&ProtectedLevels>) -> Option<String> {
    after.map_or_else(
        || Some(LOST_UNREADABLE.to_owned()),
        |levels| {
            let fell = |key, level: &Level| levels.get(key).unwrap_or(&Level::Gone) < level;
            let lost: BTreeSet<&str> = before
                .iter()
                .filter(|(key, level)| fell(key, level))
                .map(|(key, _level)| key.0.as_str())
                .collect();
            (!lost.is_empty()).then(|| format!("protected_lost={}", bounded_names(&lost)))
        },
    )
}


/// As many names as the fixed list has, that list first, then the agent's own prefix, whose packages a repository can multiply.
fn bounded_names(names: &BTreeSet<&str>) -> String {
    let fixed = PROTECTED_PACKAGES.into_iter().filter(|name| names.contains(name));
    let own = names.iter().copied().filter(|name| !PROTECTED_PACKAGES.contains(name));
    let named: Vec<&str> = fixed
        .chain(own)
        .filter(|name| valid_apt_package(name))
        .take(PROTECTED_PACKAGES.len())
        .collect();
    listed(&named, names.len())
}
