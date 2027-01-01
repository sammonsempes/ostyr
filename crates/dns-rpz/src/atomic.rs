use crate::limits::{PRIVATE_FILE_MODE, ZONE_FILE_MODE};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use tempfile::NamedTempFile;


/// Temporary file in the target directory, written, fsynced, then renamed over the target, mode 0600.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_with_mode(path, bytes, PRIVATE_FILE_MODE)
}


/// The zone file Unbound reads through a group: mode 0640.
pub fn write_zone_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_with_mode(path, bytes, ZONE_FILE_MODE)
}


/// Sets the exact mode on the open handle (fchmod, never masked by the umask).
#[cfg(unix)]
pub fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}


/// No Unix mode exists on this platform.
#[cfg(not(unix))]
pub fn set_mode(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}


/// Same as `write_atomic` with an explicit mode set on the staged handle before the fsync and the rename.
pub fn write_atomic_with_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let directory = path.parent().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut staging = NamedTempFile::new_in(directory)?;
    staging.write_all(bytes)?;
    set_mode(staging.as_file(), mode)?;
    staging.as_file().sync_all()?;
    staging.persist(path).map(|_| ()).map_err(|failure| failure.error)
}
