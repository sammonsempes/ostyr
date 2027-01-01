use thiserror::Error;


#[derive(Debug, Error)]
pub enum PathError {
    #[error("the path is {bytes} bytes, more than {max}")]
    TooLong { bytes: usize, max: usize },
    #[error("the path is not absolute")]
    NotAbsolute,
    #[error("the path holds a character outside letters, digits and ._/-+@")]
    Character,
    #[error("the path is the root directory")]
    Root,
    #[error("the path holds an empty, `.` or `..` component")]
    Component,
    #[error("a path component is longer than the {max} bytes a Tetragon Postfix value takes")]
    NameTooLong { max: usize },
    #[error("a prefix path must end with a slash and a file path must not")]
    Kind,
}


#[derive(Debug, Error)]
pub enum RoleError {
    #[error("the role name is not 1 to {max} lowercase letters, digits or inner hyphens starting with a letter")]
    Name { max: usize },
    #[error("{count} watched paths, more than {max}")]
    TooManyWatched { count: usize, max: usize },
    #[error("{count} honeytokens, more than {max}")]
    TooManyHoneytokens { count: usize, max: usize },
    #[error("watched path {index} is refused: {source}")]
    Watched {
        index: usize,
        #[source]
        source: PathError,
    },
    #[error("honeytoken {index} is refused: {source}")]
    Honeytoken {
        index: usize,
        #[source]
        source: PathError,
    },
    #[error("watched path {index} repeats watched path {first}")]
    DuplicateWatched { index: usize, first: usize },
    #[error("honeytoken {index} repeats honeytoken {first}")]
    DuplicateHoneytoken { index: usize, first: usize },
}


#[derive(Debug, Error)]
pub enum TableError {
    #[error("the table is {bytes} bytes, more than {max}")]
    TooLarge { bytes: usize, max: usize },
    #[error("the table is not valid near line {line} column {column}")]
    Parse { line: u64, column: u64 },
    #[error("table version {found} is not supported")]
    Version { found: u32 },
    #[error("{count} roles, more than {max}")]
    TooManyRoles { count: usize, max: usize },
    #[error("role {index} is refused: {source}")]
    Role {
        index: usize,
        #[source]
        source: RoleError,
    },
    #[error("role {index} repeats the name of role {first}")]
    DuplicateRole { index: usize, first: usize },
}


#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("the role watches nothing and holds no honeytoken")]
    Empty,
    #[error("{count} watched files, more than the {max} one Tetragon selector takes")]
    TooManyFiles { count: usize, max: usize },
    #[error("{count} watched prefixes, more than the {max} one Tetragon selector takes")]
    TooManyPrefixes { count: usize, max: usize },
    #[error("{count} honeytokens, more than the {max} one Tetragon selector takes")]
    TooManyHoneytokens { count: usize, max: usize },
    #[error("{call} would need {count} selectors, more than the {max} one Tetragon kprobe takes")]
    TooManySelectors { call: String, count: usize, max: usize },
    #[error("policy {policy} would need {count} `{operator}` selectors, more than the {max} one Tetragon policy loads")]
    TooManyMaps {
        policy: String,
        operator: String,
        count: usize,
        max: usize,
    },
    #[error("the policy could not be serialised: {0}")]
    Serialize(#[from] serde_saphyr::SerializeError),
}


#[derive(Debug, Error)]
pub enum CliError {
    #[error("the table could not be read: {0}")]
    Io(#[from] std::io::Error),
    #[cfg(target_os = "linux")]
    #[error("the table file is refused: {0}")]
    TableFile(#[from] core_config::trusted_file::TrustedFileError),
    #[error("an argument is not valid UTF-8")]
    Argument,
    #[error("the table is refused: {0}")]
    Table(#[from] TableError),
    #[error("no role named {0}")]
    NoRole(String),
    #[error("the role is refused: {0}")]
    Policy(#[from] PolicyError),
    #[error("line {line} of the planted identities is not `path`, `st_dev` and `inode` separated by tabs")]
    Planted { line: usize },
    #[error("the file is longer than {max} bytes")]
    TooLarge { max: usize },
    #[error("the decoys could not be planted: {0}")]
    Plant(#[from] PlantError),
    #[error("a policy file could not be written: {0}")]
    Install(#[source] std::io::Error),
    #[cfg(target_os = "linux")]
    #[error("the output directory is refused: {0}")]
    OutputDirectory(#[source] core_config::trusted_dir::TrustedDirError),
    #[error("{count} honeytokens were refused")]
    Refused { count: usize },
    #[error("usage: ostyr-fim render <roles.yaml> <role> <out-dir> | plant <roles.yaml> <role> <planted.tsv>")]
    Usage,
}


/// Why one honeytoken was not planted: a fixed reason or the OS error, never a path or content.
#[derive(Debug, Error)]
pub enum PlantRefusal {
    #[error("the token path has no directory and file name")]
    Path,
    #[error("a directory above the token is refused: {0}")]
    Directory(&'static str),
    #[error("the file at the token path is refused: {0}")]
    File(&'static str),
    #[error("a system call failed: {0}")]
    Io(#[from] std::io::Error),
}


#[derive(Debug, Error)]
pub enum PlantError {
    #[error("{count} honeytokens, more than the {max} a role holds")]
    TooMany { count: usize, max: usize },
    #[error("{count} Ostyr FIM policies are loaded: plant before loading them, or the planter alerts on itself")]
    PoliciesLoaded { count: usize },
    #[error("the loaded policies could not be listed")]
    PolicyList(#[source] std::io::Error),
    #[error("planting decoys is supported on Linux only")]
    Unsupported,
    #[error("the output path has no directory and file name")]
    OutputPath,
    #[cfg(target_os = "linux")]
    #[error("the output directory is refused: {0}")]
    Directory(#[from] core_config::trusted_dir::TrustedDirError),
    #[error("the planted identities could not be written: {0}")]
    Io(#[from] std::io::Error),
}
