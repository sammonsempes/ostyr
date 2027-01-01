use crate::types::TestResult;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use sys_windows::native::read_descriptor;
use sys_windows::service_native::create_protected_directory;
use sys_windows::types::{ProtectedDir, UpdateFileError};
use sys_windows::update_files::{available_bytes, create_new_executable, judge_program_directory, rename_replace_write_through};
use sys_windows::update_plan::MOVE_FLAGS;
use windows::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};


const PROGRAM_FILES: &str = "C:\\Program Files";


const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32";


const RUNNING_IMAGE: &str = "ping.exe";


const NEW_IMAGE: &str = "hostname.exe";


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/c";


struct Cleanup {
    directory: PathBuf,
}


impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.directory) {
            tracing::warn!(%error, "directory cleanup failed");
        }
    }
}


struct Running {
    child: Child,
}


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::warn!(%error, "child kill failed");
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "child wait failed");
        }
    }
}


pub(crate) struct Staged {
    pub(crate) directory: ProtectedDir,
    _cleanup: Cleanup,
}


pub(crate) fn staged(prefix: &str) -> Result<Staged, Box<dyn std::error::Error>> {
    let path = Path::new(PROGRAM_FILES).join(format!("{prefix}{}", std::process::id()));
    let cleanup = Cleanup { directory: path.clone() };
    let created = create_protected_directory(&path)?;
    let directory = judge_program_directory(&path)?;
    assert_eq!(created.path, directory.path);
    Ok(Staged {
        directory,
        _cleanup: cleanup,
    })
}


fn system_file(name: &str) -> PathBuf {
    Path::new(SYSTEM_DIRECTORY).join(name)
}


pub(crate) fn names(directory: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut found = std::fs::read_dir(directory)?
        .map(|entry| entry.map(|item| item.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    found.sort();
    Ok(found)
}


pub(crate) fn grant_users_write(path: &Path) -> TestResult {
    let status = Command::new("icacls").arg(path).args(["/grant", "Users:(OI)(CI)(W)"]).output()?.status;
    assert!(status.success(), "icacls failed: {status}");
    Ok(())
}


#[test]
fn the_move_flags_are_the_platform_flags() -> TestResult {
    assert_eq!(MOVE_FLAGS & MOVEFILE_WRITE_THROUGH.0, MOVEFILE_WRITE_THROUGH.0);
    assert_eq!(MOVE_FLAGS & MOVEFILE_REPLACE_EXISTING.0, MOVEFILE_REPLACE_EXISTING.0);
    assert_eq!(MOVE_FLAGS, MOVEFILE_WRITE_THROUGH.0 | MOVEFILE_REPLACE_EXISTING.0);
    Ok(())
}


#[test]
fn a_running_image_is_renamed_and_replaced() -> TestResult {
    let staged = staged("OstyrW13B2Running")?;
    let root = &staged.directory.path;
    std::fs::copy(system_file(RUNNING_IMAGE), root.join("current.exe"))?;
    std::fs::copy(system_file(NEW_IMAGE), root.join("current.exe.new"))?;
    let mut running = Running {
        child: Command::new(root.join("current.exe"))
            .args(["-t", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    };
    assert!(running.child.try_wait()?.is_none());
    rename_replace_write_through(&staged.directory, "current.exe", "previous.exe")?;
    rename_replace_write_through(&staged.directory, "current.exe.new", "current.exe")?;
    assert_eq!(std::fs::read(root.join("previous.exe"))?, std::fs::read(system_file(RUNNING_IMAGE))?);
    assert_eq!(std::fs::read(root.join("current.exe"))?, std::fs::read(system_file(NEW_IMAGE))?);
    assert_eq!(names(root)?, ["current.exe", "previous.exe"]);
    assert!(running.child.try_wait()?.is_none());
    Ok(())
}


#[test]
fn an_existing_target_is_replaced() -> TestResult {
    let staged = staged("OstyrW13B2Replace")?;
    let root = &staged.directory.path;
    std::fs::write(root.join("a.bin"), b"new")?;
    std::fs::write(root.join("b.bin"), b"old")?;
    rename_replace_write_through(&staged.directory, "a.bin", "b.bin")?;
    assert_eq!(std::fs::read(root.join("b.bin"))?, b"new");
    assert_eq!(names(root)?, ["b.bin"]);
    Ok(())
}


#[test]
fn a_hostile_name_is_refused_before_any_call_and_nothing_moves() -> TestResult {
    let staged = staged("OstyrW13B2Names")?;
    let root = &staged.directory.path;
    std::fs::write(root.join("a.bin"), b"a")?;
    let outside = root.with_extension("outside");
    let hostile = [
        "..\\escaped.bin",
        "sub\\b.bin",
        "sub/b.bin",
        "C:b.bin",
        "C:\\b.bin",
        "b.bin:stream",
        "NUL",
        "COM1",
        "..",
        ".",
        "",
        "b.bin.",
    ];
    hostile.iter().for_each(|name| {
        let verdict = rename_replace_write_through(&staged.directory, "a.bin", name);
        assert!(
            matches!(verdict, Err(UpdateFileError::BadName { role: "to", .. })),
            "{name:?}: {verdict:?}"
        );
        let backwards = rename_replace_write_through(&staged.directory, name, "a.bin");
        assert!(
            matches!(backwards, Err(UpdateFileError::BadName { role: "from", .. })),
            "{name:?}: {backwards:?}"
        );
    });
    assert_eq!(names(root)?, ["a.bin"]);
    assert!(!outside.exists());
    Ok(())
}


#[test]
fn a_directory_that_gained_a_writer_is_refused_by_the_judge_and_by_the_rename() -> TestResult {
    let staged = staged("OstyrW13B2Writer")?;
    let root = &staged.directory.path;
    std::fs::write(root.join("a.bin"), b"a")?;
    grant_users_write(root)?;
    let judged = judge_program_directory(root);
    assert!(matches!(judged, Err(UpdateFileError::DirectoryRefused { .. })), "{judged:?}");
    let renamed = rename_replace_write_through(&staged.directory, "a.bin", "b.bin");
    assert!(matches!(renamed, Err(UpdateFileError::DirectoryRefused { .. })), "{renamed:?}");
    assert_eq!(names(root)?, ["a.bin"]);
    Ok(())
}


#[test]
fn a_junction_in_the_directory_path_is_refused() -> TestResult {
    let staged = staged("OstyrW13B2Junction")?;
    let root = &staged.directory.path;
    let real = root.join("real");
    std::fs::create_dir(&real)?;
    let link = root.join("link");
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .status()?;
    assert!(status.success(), "junction creation unavailable: {status}");
    let judged = judge_program_directory(&link);
    assert!(
        matches!(&judged, Err(UpdateFileError::DirectoryRefused { reason }) if reason.contains("reparse")),
        "{judged:?}"
    );
    Ok(())
}


#[test]
fn a_handle_of_another_directory_is_refused() -> TestResult {
    let first = staged("OstyrW13B2First")?;
    let second = staged("OstyrW13B2Second")?;
    std::fs::write(second.directory.path.join("a.bin"), b"a")?;
    let mixed = ProtectedDir {
        path: second.directory.path.clone(),
        handle: first.directory.handle.try_clone()?,
    };
    let verdict = rename_replace_write_through(&mixed, "a.bin", "b.bin");
    assert!(
        matches!(verdict, Err(UpdateFileError::DirectoryRefused { reason }) if reason.contains("another directory")),
        "{verdict:?}"
    );
    assert_eq!(names(&second.directory.path)?, ["a.bin"]);
    Ok(())
}


#[test]
fn a_reparse_point_or_a_directory_as_an_entry_is_refused() -> TestResult {
    let staged = staged("OstyrW13B2Entries")?;
    let root = &staged.directory.path;
    std::fs::write(root.join("a.bin"), b"a")?;
    std::fs::write(root.join("real.bin"), b"r")?;
    std::os::windows::fs::symlink_file(root.join("real.bin"), root.join("link.bin"))?;
    std::fs::create_dir(root.join("folder"))?;
    let onto_link = rename_replace_write_through(&staged.directory, "a.bin", "link.bin");
    assert!(matches!(onto_link, Err(UpdateFileError::ReparsePoint { role: "to" })), "{onto_link:?}");
    let from_link = rename_replace_write_through(&staged.directory, "link.bin", "c.bin");
    assert!(matches!(from_link, Err(UpdateFileError::ReparsePoint { role: "from" })), "{from_link:?}");
    let onto_folder = rename_replace_write_through(&staged.directory, "a.bin", "folder");
    assert!(
        matches!(onto_folder, Err(UpdateFileError::NotRegularFile { role: "to" })),
        "{onto_folder:?}"
    );
    let from_folder = rename_replace_write_through(&staged.directory, "folder", "c.bin");
    assert!(
        matches!(from_folder, Err(UpdateFileError::NotRegularFile { role: "from" })),
        "{from_folder:?}"
    );
    assert_eq!(std::fs::read(root.join("real.bin"))?, b"r");
    assert_eq!(std::fs::read(root.join("a.bin"))?, b"a");
    Ok(())
}


#[test]
fn a_missing_source_and_a_same_name_are_named_without_a_path() -> TestResult {
    let staged = staged("OstyrW13B2Missing")?;
    let missing = rename_replace_write_through(&staged.directory, "absent.bin", "b.bin");
    assert!(
        matches!(
            &missing,
            Err(UpdateFileError::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            })
        ),
        "{missing:?}"
    );
    let same = rename_replace_write_through(&staged.directory, "a.bin", "A.BIN");
    assert!(matches!(same, Err(UpdateFileError::SameName)), "{same:?}");
    let shown = missing.as_ref().map_or_else(ToString::to_string, |()| String::new());
    let text = format!("{missing:?} {shown}");
    assert!(!text.contains("Program Files"), "{text}");
    Ok(())
}


#[test]
fn a_missing_or_relative_program_directory_is_named_without_a_path() -> TestResult {
    let absent = judge_program_directory(&Path::new(PROGRAM_FILES).join("OstyrW13B2Absent"));
    assert!(
        matches!(
            &absent,
            Err(UpdateFileError::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            })
        ),
        "{absent:?}"
    );
    let relative = judge_program_directory(Path::new("."));
    assert!(
        matches!(relative, Err(UpdateFileError::DirectoryRefused { reason }) if reason.contains("absolute")),
        "{relative:?}"
    );
    Ok(())
}


#[test]
fn the_available_bytes_of_an_existing_directory_are_read_and_a_missing_one_is_refused() -> TestResult {
    let directory = tempfile::tempdir()?;
    assert!(available_bytes(directory.path())? > 0);
    let missing = directory.path().join("missing");
    assert!(matches!(
        available_bytes(&missing),
        Err(UpdateFileError::Windows {
            operation: "GetDiskFreeSpaceExW",
            ..
        })
    ));
    Ok(())
}


const FULL_CONTROL: u32 = 0x001f_01ff;


#[test]
fn a_new_executable_is_created_once_with_the_explicit_descriptor_and_no_sharing() -> TestResult {
    let staged = staged("OstyrW13B3ANew")?;
    let root = &staged.directory.path;
    let mut file = create_new_executable(&staged.directory, "new.exe")?;
    file.write_all(b"bytes")?;
    let descriptor = read_descriptor(&file)?;
    let aces = descriptor.dacl.ok_or("no DACL")?;
    let entries: Vec<(&str, u32)> = aces.iter().map(|ace| (ace.sid.as_str(), ace.mask)).collect();
    assert_eq!(entries, [("S-1-5-18", FULL_CONTROL), ("S-1-5-32-544", FULL_CONTROL)]);
    assert!(std::fs::File::open(root.join("new.exe")).is_err());
    let again = create_new_executable(&staged.directory, "new.exe");
    assert!(
        matches!(
            again,
            Err(UpdateFileError::Windows {
                operation: "CreateFileW",
                ..
            })
        ),
        "{again:?}"
    );
    drop(file);
    assert_eq!(std::fs::read(root.join("new.exe"))?, b"bytes");
    Ok(())
}


#[test]
fn a_hostile_or_taken_name_creates_nothing() -> TestResult {
    let staged = staged("OstyrW13B3ABad")?;
    let root = &staged.directory.path;
    std::fs::create_dir(root.join("taken"))?;
    ["..\\x.exe", "a/b.exe", "NUL", "x.exe:s", ""].iter().for_each(|name| {
        let verdict = create_new_executable(&staged.directory, name);
        assert!(
            matches!(verdict, Err(UpdateFileError::BadName { role: "new", .. })),
            "{name:?}: {verdict:?}"
        );
    });
    let onto_directory = create_new_executable(&staged.directory, "taken");
    assert!(matches!(onto_directory, Err(UpdateFileError::Windows { .. })), "{onto_directory:?}");
    assert_eq!(names(root)?, ["taken"]);
    Ok(())
}


#[test]
fn a_dangling_symlink_at_the_name_is_refused_and_creates_nothing_outside() -> TestResult {
    let inside = staged("OstyrW13B3CLink")?;
    let root = &inside.directory.path;
    let outside = staged("OstyrW13B3COutside")?;
    let target = outside.directory.path.join("created-through-the-link.exe");
    std::os::windows::fs::symlink_file(&target, root.join("link.exe"))?;
    let verdict = create_new_executable(&inside.directory, "link.exe");
    assert!(
        matches!(
            verdict,
            Err(UpdateFileError::Windows {
                operation: "CreateFileW",
                ..
            })
        ),
        "{verdict:?}"
    );
    assert!(!target.exists());
    Ok(())
}


#[test]
fn a_directory_that_gained_a_writer_creates_no_executable() -> TestResult {
    let staged = staged("OstyrW13B3AWriter")?;
    let root = &staged.directory.path;
    grant_users_write(root)?;
    let verdict = create_new_executable(&staged.directory, "new.exe");
    assert!(matches!(verdict, Err(UpdateFileError::DirectoryRefused { .. })), "{verdict:?}");
    assert!(names(root)?.is_empty());
    Ok(())
}
