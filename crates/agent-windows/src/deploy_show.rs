//! Reads the text of `winget show` by its structure, never by a label: labels follow the language, and most of the text is the publisher's.

/// The installer types `winget install --installer-type` takes; a printed type outside this list is unreadable.
pub const INSTALLER_TYPES: [&str; 9] = ["burn", "exe", "inno", "msi", "msix", "nullsoft", "portable", "wix", ARCHIVE_TYPE];


pub const ARCHIVE_TYPE: &str = "zip";


/// How winget prints the type of an installer packed in an archive: `portable (zip)`.
const ARCHIVE_SUFFIX: &str = " (zip)";


const LINE_END: &str = "\r\n";


/// A line redrawn in place (the spinner, the progress bar): only what follows the last of these stays on it.
const REDRAW: char = '\r';


const VALUE_MARK: &str = ": ";


const SECTION_MARK: char = ':';


const INDENT: &str = "  ";


/// What winget resolved: the Id and the version as printed, the installer type as a word of `INSTALLER_TYPES`; no type when no installer fits this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub installer_type: Option<&'static str>,
}


pub fn installer_word(printed: &str) -> Option<&'static str> {
    let kind = if printed.ends_with(ARCHIVE_SUFFIX) { ARCHIVE_TYPE } else { printed };
    INSTALLER_TYPES.into_iter().find(|word| *word == kind)
}


fn value_of(line: &str) -> Option<&str> {
    line.split_once(VALUE_MARK).map(|(_label, value)| value)
}


/// The Id is in the last brackets of the first line that ends with one, the version is the value of the next line, the type is the first value of the last section; a sentence there says that no installer fits.
pub fn parse_show(output: &[u8]) -> Option<Shown<'_>> {
    let text = std::str::from_utf8(output).ok()?;
    let lines: Vec<&str> = text.split(LINE_END).map(|line| line.rsplit(REDRAW).next().unwrap_or(line)).collect();
    let found = lines.iter().position(|line| line.ends_with(']'))?;
    let (_name, id) = lines.get(found)?.strip_suffix(']')?.rsplit_once(" [")?;
    let version = value_of(lines.get(found + 1)?)?;
    let section = lines.iter().rposition(|line| !line.is_empty() && !line.starts_with(' '))?;
    lines.get(section)?.strip_suffix(SECTION_MARK)?;
    let first = lines.get(section + 1)?.strip_prefix(INDENT)?;
    let installer_type = match value_of(first) {
        Some(printed) => Some(installer_word(printed)?),
        None => None,
    };
    Some(Shown { id, version, installer_type })
}
