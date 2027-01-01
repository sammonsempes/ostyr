#![cfg(unix)]


mod common;


use common::types::TestResult;
use remote_shell::recording_files::{
    create_fault, create_recording, create_recording_with, dir_fault, discard_empty, open_at, open_dir_fault, open_recording_dir, recording_name,
    remove_recording, unsupported,
};
use remote_shell::recording_files_model::{DirFault, FilesError, RecordingDir};
use rustix::fs::{Mode, OFlags};
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tempfile::TempDir;


const ID: &str = "0123456789abcdef0123456789abcdef";


const FILE: &str = "0123456789abcdef0123456789abcdef.rec";


const PRIVATE: u32 = 0o700;


const MODES_REFUSED: [u32; 7] = [0o755, 0o750, 0o705, 0o701, 0o710, 0o720, 0o702];


const DIR_KIND: u32 = 0o040_000;


const USER: u32 = 1000;


const VICTIM: &[u8] = b"victim";


const MARKER: &str = "marker-directory-name";


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


fn mkdir(parent: &Path, name: &str, mode: u32) -> io::Result<PathBuf> {
    let path = parent.join(name);
    fs::create_dir(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(mode))?;
    Ok(path)
}


fn reason_of(opened: Result<RecordingDir, FilesError>) -> Option<DirFault> {
    match opened.err() {
        Some(FilesError::DirUnsafe { reason }) => Some(reason),
        _other => None,
    }
}


#[test]
fn a_private_directory_of_the_process_user_opens_and_every_wider_mode_is_refused() -> TestResult {
    let root = TempDir::new()?;
    let path = mkdir(root.path(), "rec", PRIVATE)?;
    assert!(open_recording_dir(&path).is_ok());
    for mode in MODES_REFUSED {
        fs::set_permissions(&path, Permissions::from_mode(mode))?;
        assert_eq!(reason_of(open_recording_dir(&path)), Some(DirFault::OpenToOthers), "{mode:o}");
    }
    Ok(())
}


#[test]
fn a_link_a_file_a_fifo_and_a_missing_path_are_each_a_named_refusal() -> TestResult {
    let root = TempDir::new()?;
    let real = mkdir(root.path(), "real", PRIVATE)?;
    let link = root.path().join("link");
    symlink(&real, &link)?;
    let file = root.path().join("file");
    File::create(&file)?;
    let fifo = root.path().join("fifo");
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    for refused in [&link, &file, &fifo] {
        assert_eq!(
            reason_of(open_recording_dir(refused)),
            Some(DirFault::NotADirectory),
            "{}",
            refused.display()
        );
    }
    let text = link.to_str().ok_or("path")?;
    for spelled in [format!("{text}/"), format!("{text}//"), format!("{text}/.")] {
        assert_eq!(
            reason_of(open_recording_dir(Path::new(&spelled))),
            Some(DirFault::NotADirectory),
            "{spelled}"
        );
    }
    assert!(open_recording_dir(Path::new(&format!("{}/", real.display()))).is_ok());
    assert_eq!(reason_of(open_recording_dir(&root.path().join("absent"))), Some(DirFault::Missing));
    Ok(())
}


#[test]
fn the_owner_is_judged_before_the_mode_and_against_the_effective_user() -> TestResult {
    assert_eq!(dir_fault(USER, USER, DIR_KIND | PRIVATE), None);
    assert_eq!(dir_fault(USER, 0, DIR_KIND | PRIVATE), Some(DirFault::ForeignOwner));
    assert_eq!(dir_fault(0, USER, DIR_KIND | PRIVATE), Some(DirFault::ForeignOwner));
    assert_eq!(
        open_dir_fault(&ErrorKind::PermissionDenied.into()),
        DirFault::Unreadable(ErrorKind::PermissionDenied)
    );
    Ok(())
}


#[test]
fn the_held_directory_stays_the_same_when_its_path_is_renamed_or_replaced_by_a_link() -> TestResult {
    let root = TempDir::new()?;
    let path = mkdir(root.path(), "rec", PRIVATE)?;
    let elsewhere = mkdir(root.path(), "elsewhere", PRIVATE)?;
    let dir = open_recording_dir(&path)?;
    let moved = root.path().join("moved");
    fs::rename(&path, &moved)?;
    symlink(&elsewhere, &path)?;
    create_recording(&dir, ID)?.write_all(b"x")?;
    assert_eq!(fs::read(moved.join(FILE))?, b"x");
    assert_eq!(fs::read_dir(&elsewhere)?.count(), 0);
    Ok(())
}


#[test]
fn a_second_file_for_one_session_is_refused_and_the_first_is_intact() -> TestResult {
    let root = TempDir::new()?;
    let dir = open_recording_dir(&mkdir(root.path(), "rec", PRIVATE)?)?;
    create_recording(&dir, ID)?.write_all(VICTIM)?;
    assert_eq!(create_recording(&dir, ID).err(), Some(FilesError::AlreadyRecorded));
    assert_eq!(fs::read(root.path().join("rec").join(FILE))?, VICTIM);
    Ok(())
}


#[test]
fn a_planted_link_or_fifo_is_refused_and_its_target_is_untouched() -> TestResult {
    let root = TempDir::new()?;
    let path = mkdir(root.path(), "rec", PRIVATE)?;
    let dir = open_recording_dir(&path)?;
    let victim = root.path().join("victim");
    fs::write(&victim, VICTIM)?;
    let absent = root.path().join("absent");
    for target in [&victim, &absent] {
        symlink(target, path.join(FILE))?;
        assert_eq!(create_recording(&dir, ID).err(), Some(FilesError::AlreadyRecorded));
        remove_recording(&dir, ID)?;
    }
    assert_eq!(fs::read(&victim)?, VICTIM);
    assert!(!absent.exists());
    rustix::fs::mknodat(rustix::fs::CWD, path.join(FILE), rustix::fs::FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(create_recording(&dir, ID).err(), Some(FilesError::AlreadyRecorded));
    Ok(())
}


fn hostile_ids() -> Vec<String> {
    let digits = |count: usize| "a".repeat(count);
    vec![
        "../x".to_owned(),
        "a/../../x".to_owned(),
        "a/b".to_owned(),
        String::new(),
        digits(ID.len() - 1),
        digits(ID.len() + 1),
        ID.to_ascii_uppercase(),
        format!("-{}", digits(ID.len() - 1)),
        format!("{}\0", digits(ID.len() - 1)),
        format!("{}/", digits(ID.len() - 1)),
        format!("{}g", digits(ID.len() - 1)),
        format!("../{}", digits(ID.len() - "../".len())),
        format!("{ID}\n"),
        "\u{661}".repeat(ID.len() / "\u{661}".len()),
    ]
}


fn never_called(_dir: &File, _name: &str, _flags: OFlags, _mode: Mode) -> io::Result<File> {
    Err(ErrorKind::BrokenPipe.into())
}


#[test]
fn an_id_outside_32_lowercase_hex_is_refused_before_any_call() -> TestResult {
    let root = TempDir::new()?;
    let dir = open_recording_dir(&mkdir(root.path(), "rec", PRIVATE)?)?;
    for id in hostile_ids() {
        assert_eq!(recording_name(&id), Err(FilesError::BadSessionId), "{id:?}");
        assert_eq!(
            create_recording_with(never_called, &dir, &id).err(),
            Some(FilesError::BadSessionId),
            "{id:?}"
        );
        assert_eq!(remove_recording(&dir, &id), Err(FilesError::BadSessionId), "{id:?}");
    }
    assert_eq!(recording_name(ID)?, FILE);
    assert_eq!(
        create_recording_with(never_called, &dir, ID).err(),
        Some(FilesError::Create(ErrorKind::BrokenPipe))
    );
    Ok(())
}


/// Opens nothing unless each flag, the exact mode and a close-on-exec held directory are there: `O_EXCL` alone would hide a missing `O_NOFOLLOW`.
fn strict_open(dir: &File, name: &str, flags: OFlags, mode: Mode) -> io::Result<File> {
    let wanted = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let held_closes_on_exec = rustix::io::fcntl_getfd(dir)?.contains(rustix::io::FdFlags::CLOEXEC);
    if held_closes_on_exec && flags == wanted && mode == Mode::RUSR | Mode::WUSR && name == FILE {
        open_at(dir, name, flags, mode)
    } else {
        Err(ErrorKind::InvalidInput.into())
    }
}


#[test]
fn the_file_is_asked_for_with_every_flag_and_owner_only_mode() -> TestResult {
    let root = TempDir::new()?;
    let dir = open_recording_dir(&mkdir(root.path(), "rec", PRIVATE)?)?;
    assert!(create_recording_with(strict_open, &dir, ID).is_ok());
    Ok(())
}


#[test]
fn an_empty_file_is_taken_back_and_one_already_gone_is_only_logged() -> TestResult {
    assert!(*LOGGING);
    let root = TempDir::new()?;
    let path = mkdir(root.path(), "rec", PRIVATE)?;
    let dir = open_recording_dir(&path)?;
    create_recording(&dir, ID)?;
    discard_empty(&dir, ID);
    assert_eq!(fs::read_dir(&path)?.count(), 0);
    assert_eq!(remove_recording(&dir, ID), Err(FilesError::Remove(ErrorKind::NotFound)));
    discard_empty(&dir, ID);
    Ok(())
}


#[test]
fn no_refusal_repeats_a_path_or_an_id() -> TestResult {
    let root = TempDir::new()?;
    let wide = mkdir(root.path(), MARKER, MODES_REFUSED.first().copied().ok_or("mode")?)?;
    let refusals = [
        open_recording_dir(&wide).err().ok_or("opened")?,
        open_recording_dir(&wide.join("absent")).err().ok_or("opened")?,
        recording_name(MARKER).err().ok_or("named")?,
    ];
    for refusal in refusals {
        assert!(!format!("{refusal} {refusal:?}").contains(MARKER));
    }
    let texts = [
        (DirFault::Missing, "missing"),
        (DirFault::NotADirectory, "not a directory, or a symbolic link"),
        (DirFault::OpenToOthers, "the group or others have access"),
        (DirFault::ForeignOwner, "owned by another user"),
        (DirFault::Unreadable(ErrorKind::Other), "cannot be opened: Other"),
    ];
    for (reason, text) in texts {
        assert_eq!(
            FilesError::DirUnsafe { reason }.to_string(),
            format!("recordings directory refused: {text}")
        );
    }
    assert_eq!(create_fault(&ErrorKind::StorageFull.into()), FilesError::Create(ErrorKind::StorageFull));
    Ok(())
}


#[test]
fn a_system_without_openat_gets_a_named_refusal() -> TestResult {
    assert_eq!(unsupported(), FilesError::Unsupported);
    assert_eq!(unsupported().to_string(), "recording files are not supported on this system");
    Ok(())
}
