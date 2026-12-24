//! Reads the version table of `apt-cache policy`: which versions a source other than dpkg's own records still offers.

/// Cap of a version table: about 5 000 versions of one package, 1 000 times the largest one measured.
pub const POLICY_CAP_BYTES: usize = 1_048_576;


/// dpkg's own records, which list the installed version whether or not a repository still has it.
const DPKG_STATUS_SOURCE: &str = "/var/lib/dpkg/status";


const INSTALLED_LABEL: &str = "  Installed: ";


const CANDIDATE_LABEL: &str = "  Candidate: ";


const TABLE_LABEL: &str = "  Version table:";


/// How a version line begins; a source line has at least one more space.
const VERSION_MARKS: [&str; 2] = ["     ", " *** "];


const SOURCE_MARK: &str = "      ";


/// Follows the priority of a version offered to a part of the machines only.
const PHASED_START: &str = "(phased ";


const PHASED_END: &str = "%)";


/// The versions read so far that a repository offers, and the version whose sources are being read.
#[derive(Default)]
struct Table<'a> {
    current: Option<&'a str>,
    offered: Vec<String>,
}


/// The versions of `package` with a source other than dpkg's records; none when any line is not one apt prints for this package.
pub fn offered_versions(text: &str, package: &str) -> Option<Vec<String>> {
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let title = lines.next()?.strip_suffix(':')?;
    let headed =
        title == package && lines.next()?.starts_with(INSTALLED_LABEL) && lines.next()?.starts_with(CANDIDATE_LABEL) && lines.next()? == TABLE_LABEL;
    headed.then_some(())?;
    lines.try_fold(Table::default(), take_line).map(|table| table.offered)
}


fn take_line<'a>(table: Table<'a>, line: &'a str) -> Option<Table<'a>> {
    if line.starts_with(SOURCE_MARK) {
        take_source(table, line.trim_start_matches(' '))
    } else {
        let version = VERSION_MARKS.iter().find_map(|mark| line.strip_prefix(mark)).and_then(version_of)?;
        Some(Table {
            current: Some(version),
            ..table
        })
    }
}


/// `<version> <priority>`, and the share of the machines when it is phased.
fn version_of(line: &str) -> Option<&str> {
    let (version, rest) = line.split_once(' ')?;
    let (priority, phase) = rest.split_once(' ').unwrap_or((rest, ""));
    (is_priority(priority) && (phase.is_empty() || is_phase(phase))).then_some(version)
}


/// `<priority> <source>`, under the version it offers.
fn take_source<'a>(table: Table<'a>, line: &str) -> Option<Table<'a>> {
    let (priority, source) = line.split_once(' ')?;
    let version = table.current.filter(|_version| is_priority(priority) && !source.is_empty())?;
    let added = (source != DPKG_STATUS_SOURCE).then(|| version.to_owned());
    Some(Table {
        offered: table.offered.into_iter().chain(added).collect(),
        ..table
    })
}


fn is_priority(text: &str) -> bool {
    text.parse::<i32>().is_ok()
}


fn is_phase(text: &str) -> bool {
    text.strip_prefix(PHASED_START)
        .and_then(|rest| rest.strip_suffix(PHASED_END))
        .is_some_and(|share| share.parse::<u8>().is_ok())
}
