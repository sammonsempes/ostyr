#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_file::TrustedFileError;
use core_pg::error::PgError;
use intel_feeds::error::pg_category;
use intel_feeds::files::{pg_error, read_trusted};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use types::TestResult;


const LIMIT: u64 = 16;


const WORLD_WRITABLE: u32 = 0o666;


const READABLE: u32 = 0o644;


#[test]
fn a_ca_file_is_read_through_the_trusted_open_and_capped() -> TestResult {
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    fs::write(&ca, "pem")?;
    assert_eq!(read_trusted(&ca, LIMIT)?.as_slice(), b"pem");
    fs::write(&ca, "x".repeat(usize::try_from(LIMIT)? + 1))?;
    assert!(matches!(read_trusted(&ca, LIMIT), Err(PgError::TooLarge { .. })));
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&ca, &link)?;
    assert!(matches!(read_trusted(&link, LIMIT), Err(PgError::SecretSymlink { .. })));
    let fifo = dir.path().join("fifo.pem");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(matches!(read_trusted(&fifo, LIMIT), Err(PgError::NotRegular { .. })));
    assert!(matches!(read_trusted(&dir.path().join("absent"), LIMIT), Err(PgError::Io { .. })));
    fs::write(&ca, "pem")?;
    fs::set_permissions(&ca, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(matches!(read_trusted(&ca, LIMIT), Err(PgError::SecretMode { .. })));
    fs::set_permissions(&ca, fs::Permissions::from_mode(READABLE))?;
    fs::hard_link(&ca, dir.path().join("second.pem"))?;
    let linked = read_trusted(&ca, LIMIT).err().ok_or("a linked CA was read")?;
    assert!(linked.to_string().ends_with("links"));
    Ok(())
}


#[test]
fn each_refusal_keeps_its_category() -> TestResult {
    let file = || "f".to_owned();
    let map = |failure| pg_error(file(), LIMIT, failure);
    assert!(matches!(map(TrustedFileError::Io(io::Error::other("x"))), PgError::Io { .. }));
    assert!(matches!(
        map(TrustedFileError::Directory(TrustedDirError::Refused("x"))),
        PgError::Io { .. }
    ));
    assert!(matches!(map(TrustedFileError::Symlink), PgError::SecretSymlink { .. }));
    assert!(matches!(map(TrustedFileError::Mode), PgError::SecretMode { .. }));
    assert!(matches!(map(TrustedFileError::Owner), PgError::SecretOwner { .. }));
    assert!(matches!(map(TrustedFileError::TooLarge), PgError::TooLarge { limit: LIMIT, .. }));
    assert!(matches!(map(TrustedFileError::NotRegular), PgError::NotRegular { .. }));
    let linked = map(TrustedFileError::Links);
    assert!(matches!(linked, PgError::Io { .. }));
    assert!(std::error::Error::source(&linked).is_some_and(|source| source.to_string() == "links"));
    let names = [
        pg_category(&PgError::Io {
            file: file(),
            source: io::Error::other("x"),
        }),
        pg_category(&PgError::NotRegular { file: file() }),
        pg_category(&PgError::SecretSymlink { file: file() }),
        pg_category(&PgError::SecretMode { file: file() }),
        pg_category(&PgError::SecretOwner { file: file() }),
        pg_category(&PgError::TooLarge { file: file(), limit: 1 }),
        pg_category(&PgError::EmptyPassword { file: file() }),
        pg_category(&PgError::DeadlineOverflow),
    ];
    assert_eq!(
        names,
        [
            "unreadable",
            "not a regular file",
            "not a regular file",
            "permissions",
            "permissions",
            "too large",
            "empty",
            "invalid"
        ]
    );
    Ok(())
}
