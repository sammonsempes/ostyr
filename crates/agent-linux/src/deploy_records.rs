//! The one parser of dpkg's records, and the packages of the machine that a failed deployment finds half installed.
use crate::deploy::{check_name, probe, DPKG_QUERY_PATH, PKGNAMES_CAP_BYTES};
use crate::deploy_slot::DeployEnv;
use agent_command::action::valid_apt_package;
use secrecy::ExposeSecret;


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


/// The most names a record gives; the others are counted.
pub const MAX_HALF_NAMES: usize = 5;


/// Stands for the list when nothing is named; never a valid package name.
const NO_NAME: &str = "-";


/// Says that the records could not be read; never a valid package name.
const HALF_UNREADABLE: &str = "half_installed_unreadable";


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
pub fn half_installed_text(env: &DeployEnv, package: &str) -> String {
    read_records(env, &[]).map_or_else(|| HALF_UNREADABLE.to_owned(), |records| name_half(env, package, &records))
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
    let others = half.len() - named.len();
    let names = if named.is_empty() { NO_NAME.to_owned() } else { named.join(",") };
    format!("half_installed={names} others={others}")
}
