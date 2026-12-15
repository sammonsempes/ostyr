//! The `install` mode: protected directories, the program copied under Program Files, then the service registered through `sys-windows`.

use crate::serve::{ServeError, SERVICE_WORD};
use crate::service::SERVICE_NAME;
use crate::types::WriteKeysFn;
use agent_command::release::{parse_release_keys, MAX_RELEASE_KEYS_BYTES};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use sys_windows::service_plan::{executable_digest, MAX_EXECUTABLE_BYTES};
use sys_windows::types::{Installed, ProtectedDir, ServiceError, ServiceSpec};


pub const PROGRAM_DIRECTORY: &str = "C:\\Program Files\\Ostyr";


pub const PROGRAM_PATH: &str = "C:\\Program Files\\Ostyr\\ostyr-agent-windows.exe";


pub const DATA_DIRECTORY: &str = "C:\\ProgramData\\Ostyr";


pub const STATE_DIRECTORY: &str = "C:\\ProgramData\\Ostyr\\state";


pub const SPOOL_DIRECTORY: &str = "C:\\ProgramData\\Ostyr\\spool";


pub const SPOOL_FILE: &str = "C:\\ProgramData\\Ostyr\\spool\\spool";


/// The directories created one level at a time, in order, after the program directory.
pub const DATA_DIRECTORIES: [&str; 3] = [DATA_DIRECTORY, STATE_DIRECTORY, SPOOL_DIRECTORY];


/// What the installer takes from outside, so a test can replace each piece.
#[derive(Clone, Copy)]
pub struct InstallOps<'a> {
    pub system_volume_ok: &'a dyn Fn() -> bool,
    pub current_exe: &'a dyn Fn() -> std::io::Result<PathBuf>,
    pub create_directory: &'a dyn Fn(&Path) -> Result<ProtectedDir, ServiceError>,
    pub install_executable: &'a dyn Fn(&Path, &ProtectedDir) -> Result<Installed, ServiceError>,
    pub register: &'a dyn Fn(&ServiceSpec) -> Result<(), ServiceError>,
    pub read_program: &'a dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    pub read_keys: &'a dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    pub write_keys: &'a WriteKeysFn<'a>,
}


/// The service registration: the word, the state directory, the spool file.
pub fn service_spec(executable: &Path) -> ServiceSpec {
    ServiceSpec {
        name: SERVICE_NAME.to_owned(),
        executable: executable.display().to_string(),
        arguments: vec![SERVICE_WORD.to_owned(), STATE_DIRECTORY.to_owned(), SPOOL_FILE.to_owned()],
    }
}


/// The program file read whole, at most `MAX_EXECUTABLE_BYTES`; one more byte is an error.
pub fn read_program_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_EXECUTABLE_BYTES).read_to_end(&mut bytes)?;
    let mut probe = [0u8; 1];
    if file.read(&mut probe)? == 0 {
        Ok(bytes)
    } else {
        Err(std::io::Error::other("the program is larger than the installer reads"))
    }
}


/// The release keys file read for the installer, at most `MAX_RELEASE_KEYS_BYTES`; one more byte is an error.
pub fn read_keys_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_RELEASE_KEYS_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_RELEASE_KEYS_BYTES) {
        Ok(bytes)
    } else {
        Err(std::io::Error::other("the release keys file is over its cap"))
    }
}


/// The keys the operator hands over, read and parsed before anything is created: a refused file changes nothing.
pub fn checked_keys(ops: &InstallOps<'_>, path: &Path) -> Result<Vec<u8>, ServeError> {
    let bytes = (ops.read_keys)(path).map_err(ServeError::ReleaseKeysRead)?;
    parse_release_keys(&bytes).map_err(|_refusal| ServeError::ReleaseKeysInvalid)?;
    Ok(bytes)
}


pub fn hex_text(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}


/// The installed path of an outcome and whether this run wrote it.
pub fn outcome_parts(outcome: Installed) -> (PathBuf, bool) {
    match outcome {
        Installed::Created(path) => (path, true),
        Installed::Reused(path) => (path, false),
    }
}


/// The whole install: the program directory (not elevated: nothing is created), the program, the data directories, then the service last.
pub fn install_with(ops: &InstallOps<'_>, release_keys: Option<&Path>, out: &mut dyn Write) -> Result<(), ServeError> {
    if !(ops.system_volume_ok)() {
        Err(ServeError::SystemVolume)?;
    }
    let keys = release_keys.map(|path| checked_keys(ops, path)).transpose()?;
    let source = (ops.current_exe)().map_err(ServeError::Program)?;
    let program_directory = (ops.create_directory)(Path::new(PROGRAM_DIRECTORY))?;
    let (installed, created) = outcome_parts((ops.install_executable)(&source, &program_directory)?);
    if installed != Path::new(PROGRAM_PATH) {
        Err(ServeError::ProgramName)?;
    }
    let data_directories = DATA_DIRECTORIES
        .iter()
        .try_fold(Vec::new(), |mut made, path| -> Result<Vec<ProtectedDir>, ServeError> {
            let directory = (ops.create_directory)(Path::new(path))?;
            if *path == STATE_DIRECTORY {
                keys.as_deref().map_or(Ok(()), |bytes| (ops.write_keys)(&directory, bytes))?;
            }
            made.push(directory);
            Ok(made)
        })?;
    let digest = hex_text(&executable_digest(&(ops.read_program)(&installed).map_err(ServeError::Program)?));
    (ops.register)(&service_spec(&installed))?;
    drop(data_directories);
    drop(program_directory);
    let word = if created { "created" } else { "reused" };
    writeln!(out, "installed {} ({word}) sha256 {digest}", installed.display()).map_err(ServeError::Report)?;
    keys.iter()
        .try_for_each(|_installed| writeln!(out, "release keys installed"))
        .map_err(ServeError::Report)
}


#[cfg(windows)]
pub fn system_volume_ok() -> bool {
    Path::new(crate::model::WEVTUTIL_PATH).is_file()
}


#[cfg(windows)]
pub const PRODUCTION: InstallOps<'static> = InstallOps {
    system_volume_ok: &system_volume_ok,
    current_exe: &std::env::current_exe,
    create_directory: &sys_windows::service_native::create_protected_directory,
    install_executable: &sys_windows::service_native::install_executable,
    register: &sys_windows::service_native::register_service,
    read_program: &read_program_capped,
    read_keys: &read_keys_capped,
    write_keys: &write_release_keys,
};


/// The keys file created once in the judged state directory, owned by Administrators and writable by SYSTEM and Administrators only; an existing file is never touched.
#[cfg(windows)]
pub fn write_release_keys(directory: &ProtectedDir, bytes: &[u8]) -> Result<(), ServeError> {
    match sys_windows::secret_file::create_new_secret(directory, crate::update_stage::RELEASE_KEYS_FILE) {
        Err(sys_windows::types::UpdateFileError::Exists) => Err(ServeError::ReleaseKeysExist),
        Err(error) => Err(ServeError::ReleaseKeysFile(error)),
        Ok(mut file) => file.write_all(bytes).and_then(|()| file.sync_all()).map_err(ServeError::ReleaseKeysWrite),
    }
}


#[cfg(windows)]
pub fn run_install_mode(release_keys: Option<&Path>) -> Result<(), ServeError> {
    install_with(&PRODUCTION, release_keys, &mut std::io::stdout())
}


#[cfg(not(windows))]
pub fn run_install_mode(_release_keys: Option<&Path>) -> Result<(), ServeError> {
    Err(ServeError::InstallUnavailable)
}
