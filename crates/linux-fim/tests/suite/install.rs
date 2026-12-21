use crate::support::{DEFAULT_TABLE, FIXTURES, SMALL_CAP};
use crate::types::TestResult;
use core_config::trusted_file::TrustedFileError;
use linux_fim::error::{CliError, PlantError};
use linux_fim::install::{install_failure, plant_all, render_to_dir, run};
use linux_fim::limits::default_limits;
use linux_fim::model::Limits;
use linux_fim::plant::{os_ops, PlantOps, PERMISSION_MASK};
use linux_fim::policy::policy_names;
use rustix::fs::{Mode, RawMode};
use rustix::io::Errno;
use rustix::process::umask;
use std::fs::{self, create_dir, set_permissions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::{tempdir_in, TempDir};


const HOMELAB_FILES: usize = 16;


const NARROW_UMASK: RawMode = 0o077;


const POLICY_MODE: u32 = 0o644;


const DIRECTORY_OPEN: u32 = 0o755;


const GROUP_WRITABLE: u32 = 0o775;


const TOKEN_TABLE: &str = "version: 1\nroles:\n  - name: decoy\n    honeytokens:\n      - { path: /var/backups/.canary, kind: canary }\n";


fn scratch() -> Result<TempDir, Box<dyn std::error::Error>> {
    Ok(tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


fn nothing_loaded() -> io::Result<String> {
    Ok("ID NAME STATE\n".to_string())
}


fn failing_claim(_handle: &OwnedFd, _uid: u32, _mode: RawMode) -> Result<(), Errno> {
    Err(Errno::PERM)
}


fn ops(root: &Path) -> PlantOps {
    PlantOps {
        root: root.to_path_buf(),
        list_policies: nothing_loaded,
        ..os_ops()
    }
}


fn render_into(directory: &Path, role: &str) -> Result<usize, CliError> {
    render_to_dir(
        Path::new(DEFAULT_TABLE),
        role,
        directory,
        &default_limits(),
        &ops(Path::new("/")),
        &mut Vec::new(),
    )
}


fn output_directory(parent: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let directory = parent.join("out");
    create_dir(&directory)?;
    set_permissions(&directory, fs::Permissions::from_mode(DIRECTORY_OPEN))?;
    Ok(directory)
}


#[test]
fn every_policy_of_homelab_is_one_file_and_the_files_are_the_golden_policy() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let mut out = Vec::new();
    let count = render_to_dir(
        Path::new(DEFAULT_TABLE),
        "homelab",
        &directory,
        &default_limits(),
        &ops(Path::new("/")),
        &mut out,
    )?;
    let documents: Vec<String> = policy_names("homelab")
        .iter()
        .filter_map(|name| fs::read_to_string(directory.join(format!("{name}.yaml"))).ok())
        .collect();
    assert_eq!(count, HOMELAB_FILES);
    assert_eq!(documents.len(), HOMELAB_FILES);
    assert_eq!(fs::read_dir(&directory)?.count(), HOMELAB_FILES);
    assert_eq!(documents.join("---\n"), fs::read_to_string(format!("{FIXTURES}homelab.policy.yaml"))?);
    assert_eq!(String::from_utf8(out)?, format!("rendered {HOMELAB_FILES}\n"));
    Ok(())
}


#[test]
fn the_policy_files_are_0644_whatever_the_umask() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let before = umask(Mode::from_raw_mode(NARROW_UMASK));
    let result = render_into(&directory, "homelab");
    umask(before);
    result?;
    let modes: Vec<u32> = fs::read_dir(&directory)?
        .map(|entry| Ok(entry?.metadata()?.permissions().mode() & PERMISSION_MASK))
        .collect::<Result<Vec<u32>, io::Error>>()?;
    assert_eq!(modes.len(), HOMELAB_FILES);
    assert!(modes.iter().all(|mode| *mode == POLICY_MODE));
    Ok(())
}


#[test]
fn an_existing_file_of_a_policy_name_is_replaced() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let name = directory.join("ostyr-fim-homelab.yaml");
    fs::write(&name, "old")?;
    render_into(&directory, "homelab")?;
    assert!(fs::read_to_string(&name)?.contains("name: ostyr-fim-homelab"));
    Ok(())
}


#[test]
fn a_symlink_at_a_policy_name_is_replaced_not_followed() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let target = tree.path().join("victim");
    fs::write(&target, "keep")?;
    symlink(&target, directory.join("ostyr-fim-homelab.yaml"))?;
    render_into(&directory, "homelab")?;
    assert_eq!(fs::read_to_string(&target)?, "keep");
    assert!(!fs::symlink_metadata(directory.join("ostyr-fim-homelab.yaml"))?.file_type().is_symlink());
    Ok(())
}


#[test]
fn a_directory_at_a_policy_name_fails_and_leaves_no_staging_file() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    create_dir(directory.join("ostyr-fim-homelab.yaml"))?;
    let result = render_into(&directory, "homelab");
    let message = result.as_ref().err().map(ToString::to_string).ok_or("no error")?;
    assert!(matches!(result, Err(CliError::Install(_))));
    assert!(message.starts_with("a policy file could not be written: "));
    assert!(!message.contains("planted"));
    assert!(fs::read_dir(&directory)?.all(|entry| entry.is_ok_and(|item| !item.file_name().to_string_lossy().ends_with(".tmp"))));
    Ok(())
}


#[test]
fn a_symlinked_output_directory_is_refused_and_nothing_is_written() -> TestResult {
    let tree = scratch()?;
    let real = output_directory(tree.path())?;
    let link = tree.path().join("link");
    symlink(&real, &link)?;
    assert!(matches!(render_into(&link, "homelab"), Err(CliError::OutputDirectory(_))));
    assert_eq!(fs::read_dir(&real)?.count(), 0);
    Ok(())
}


#[test]
fn a_group_writable_output_directory_is_refused() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    set_permissions(&directory, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(render_into(&directory, "homelab"), Err(CliError::OutputDirectory(_))));
    assert_eq!(fs::read_dir(&directory)?.count(), 0);
    Ok(())
}


#[test]
fn a_missing_output_directory_is_refused() -> TestResult {
    let tree = scratch()?;
    assert!(matches!(
        render_into(&tree.path().join("absent"), "homelab"),
        Err(CliError::OutputDirectory(_))
    ));
    Ok(())
}


#[test]
fn a_role_name_starting_with_a_dash_is_no_role_and_writes_nothing() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    assert!(matches!(render_into(&directory, "-x"), Err(CliError::NoRole(name)) if name == "-x"));
    assert_eq!(fs::read_dir(&directory)?.count(), 0);
    Ok(())
}


#[test]
fn a_table_over_the_byte_cap_is_refused_before_any_file() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let limits = Limits {
        max_table_bytes: SMALL_CAP,
        ..default_limits()
    };
    let result = render_to_dir(
        Path::new(DEFAULT_TABLE),
        "homelab",
        &directory,
        &limits,
        &ops(Path::new("/")),
        &mut Vec::new(),
    );
    assert!(matches!(result, Err(CliError::TableFile(TrustedFileError::TooLarge))));
    assert_eq!(fs::read_dir(&directory)?.count(), 0);
    Ok(())
}


#[test]
fn a_failing_report_writer_is_an_io_error() -> TestResult {
    struct Closed;
    impl io::Write for Closed {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let result = render_to_dir(
        Path::new(DEFAULT_TABLE),
        "homelab",
        &directory,
        &default_limits(),
        &ops(Path::new("/")),
        &mut Closed,
    );
    assert!(matches!(result, Err(CliError::Io(_))));
    Ok(())
}


#[test]
fn a_role_without_honeytokens_plants_an_empty_file() -> TestResult {
    let tree = scratch()?;
    let planted = tree.path().join("planted.tsv");
    let mut out = Vec::new();
    plant_all(Path::new(DEFAULT_TABLE), "homelab", &planted, &ops(tree.path()), &mut out)?;
    assert_eq!(fs::read(&planted)?, b"");
    assert_eq!(String::from_utf8(out)?, "planted 0 refused 0\n");
    Ok(())
}


#[test]
fn a_refused_honeytoken_is_an_error_after_the_file_is_written() -> TestResult {
    let tree = scratch()?;
    let table = tree.path().join("roles.yaml");
    fs::write(&table, TOKEN_TABLE)?;
    let planted = tree.path().join("planted.tsv");
    let refusing = PlantOps {
        claim: failing_claim,
        ..ops(&tree.path().join("root"))
    };
    create_dir(tree.path().join("root"))?;
    let result = plant_all(&table, "decoy", &planted, &refusing, &mut Vec::new());
    assert!(matches!(result, Err(CliError::Refused { count: 1 })));
    assert_eq!(fs::read(&planted)?, b"");
    Ok(())
}


#[test]
fn run_dispatches_render_and_plant_and_refuses_anything_else() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let planted = tree.path().join("planted.tsv");
    let table = DEFAULT_TABLE;
    let (out_text, planted_text) = (directory.to_string_lossy().into_owned(), planted.to_string_lossy().into_owned());
    run(&["render", table, "homelab", &out_text], &ops(Path::new("/")), &mut Vec::new())?;
    run(&["plant", table, "homelab", &planted_text], &ops(tree.path()), &mut Vec::new())?;
    assert_eq!(fs::read_dir(&directory)?.count(), HOMELAB_FILES);
    assert!(planted.exists());
    assert!(matches!(run(&[], &ops(tree.path()), &mut Vec::new()), Err(CliError::Usage)));
    assert!(matches!(
        run(&["classify", table, "homelab"], &ops(tree.path()), &mut Vec::new()),
        Err(CliError::Usage)
    ));
    Ok(())
}


#[test]
fn the_binary_renders_and_exits_zero() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let output = Command::new(env!("CARGO_BIN_EXE_ostyr-fim"))
        .args(["render", DEFAULT_TABLE, "homelab"])
        .arg(&directory)
        .output()?;
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout)?, format!("rendered {HOMELAB_FILES}\n"));
    assert_eq!(fs::read_dir(&directory)?.count(), HOMELAB_FILES);
    Ok(())
}


#[test]
fn the_binary_exits_non_zero_on_a_bad_command_and_on_a_missing_table() -> TestResult {
    let tree = scratch()?;
    let none = Command::new(env!("CARGO_BIN_EXE_ostyr-fim")).output()?;
    let missing = Command::new(env!("CARGO_BIN_EXE_ostyr-fim"))
        .args(["plant"])
        .arg(tree.path().join("none.yaml"))
        .args(["homelab"])
        .arg(tree.path().join("planted.tsv"))
        .output()?;
    assert!(!none.status.success());
    assert!(String::from_utf8(none.stderr)?.contains("usage: ostyr-fim"));
    assert!(!missing.status.success());
    assert!(!tree.path().join("planted.tsv").exists());
    Ok(())
}


#[test]
fn a_role_that_renders_nothing_is_a_policy_refusal_and_writes_nothing() -> TestResult {
    let tree = scratch()?;
    let directory = output_directory(tree.path())?;
    let table = tree.path().join("roles.yaml");
    fs::write(&table, "version: 1\nroles:\n  - name: empty\n")?;
    let result = render_to_dir(&table, "empty", &directory, &default_limits(), &ops(Path::new("/")), &mut Vec::new());
    assert!(matches!(result, Err(CliError::Policy(_))));
    assert_eq!(fs::read_dir(&directory)?.count(), 0);
    Ok(())
}


#[test]
fn an_unexpected_staging_failure_keeps_its_own_kind() -> TestResult {
    assert!(matches!(
        install_failure(PlantError::Unsupported),
        CliError::Plant(PlantError::Unsupported)
    ));
    assert!(matches!(install_failure(PlantError::OutputPath), CliError::Plant(PlantError::OutputPath)));
    Ok(())
}
