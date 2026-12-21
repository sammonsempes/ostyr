use crate::support::{DEFAULT_TABLE, SMALL_CAP};
use crate::types::TestResult;
use core_config::trusted_file::TrustedFileError;
use linux_fim::cli::role_of;
use linux_fim::error::{CliError, TableError};
use linux_fim::install::run_os;
use linux_fim::limits::default_limits;
use linux_fim::model::Limits;
use linux_fim::plant::os_ops;
use linux_fim::policy::{build_policies, string_selectors};
use linux_fim::roles::{load_roles, parse_refusal};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use serde::de::Error as _;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, set_permissions};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::{tempdir_in, TempDir};


const MARKER: &str = "MARKERTEXT-4f1c9a";


const OTHER_USER: u32 = 65534;


const GROUP_WRITABLE: u32 = 0o664;


const WORLD_WRITABLE: u32 = 0o646;


const TABLE_MODE: u32 = 0o644;


const SECOND_LINE: u64 = 2;


const KPROBE_SELECTOR_LIMIT: usize = 5;


fn scratch() -> Result<TempDir, Box<dyn Error>> {
    Ok(tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


fn table_in(directory: &Path, text: &str) -> Result<PathBuf, Box<dyn Error>> {
    let table = directory.join("roles.yaml");
    fs::write(&table, text)?;
    set_permissions(&table, fs::Permissions::from_mode(TABLE_MODE))?;
    Ok(table)
}


fn role_result(table: &Path) -> Result<(), CliError> {
    role_of(table, "homelab", &default_limits()).map(|_| ())
}


fn chain_text(error: &(dyn Error + 'static)) -> String {
    let chain: Vec<&(dyn Error + 'static)> = std::iter::successors(Some(error), |inner: &&(dyn Error + 'static)| Error::source(*inner)).collect();
    chain.iter().map(|inner| format!("{inner} {inner:?}")).collect::<Vec<String>>().join(" ")
}


#[test]
fn a_trusted_table_is_read() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    assert_eq!(role_of(&table, "homelab", &default_limits())?.name, "homelab");
    Ok(())
}


#[test]
fn a_symlinked_table_is_refused_and_its_text_never_read() -> TestResult {
    let tree = scratch()?;
    let target = table_in(tree.path(), &format!("{MARKER}: root:*:20743\n"))?;
    let link = tree.path().join("link.yaml");
    symlink(&target, &link)?;
    let result = role_result(&link);
    assert!(matches!(result, Err(CliError::TableFile(TrustedFileError::Symlink))));
    assert!(!chain_text(&result.err().ok_or("no error")?).contains(MARKER));
    Ok(())
}


#[test]
fn a_table_owned_by_another_user_is_refused() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    chown(&table, Some(OTHER_USER), None)?;
    assert!(matches!(role_result(&table), Err(CliError::TableFile(TrustedFileError::Owner))));
    Ok(())
}


#[test]
fn a_group_or_world_writable_table_is_refused() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    set_permissions(&table, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(role_result(&table), Err(CliError::TableFile(TrustedFileError::Mode))));
    set_permissions(&table, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(matches!(role_result(&table), Err(CliError::TableFile(TrustedFileError::Mode))));
    Ok(())
}


#[test]
fn a_fifo_table_is_refused_without_blocking() -> TestResult {
    let tree = scratch()?;
    let fifo = tree.path().join("fifo.yaml");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(TABLE_MODE), 0)?;
    assert!(matches!(role_result(&fifo), Err(CliError::TableFile(TrustedFileError::NotRegular))));
    Ok(())
}


#[test]
fn a_table_in_a_group_writable_directory_is_refused() -> TestResult {
    let tree = scratch()?;
    let directory = tree.path().join("shared");
    fs::create_dir(&directory)?;
    let table = table_in(&directory, &fs::read_to_string(DEFAULT_TABLE)?)?;
    set_permissions(&directory, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(role_result(&table), Err(CliError::TableFile(TrustedFileError::Directory(_)))));
    Ok(())
}


#[test]
fn a_table_with_a_hard_link_is_refused() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    fs::hard_link(&table, tree.path().join("second.yaml"))?;
    assert!(matches!(role_result(&table), Err(CliError::TableFile(TrustedFileError::Links))));
    Ok(())
}


#[test]
fn a_table_over_the_cap_is_refused_with_the_cap_text() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    let limits = Limits {
        max_table_bytes: SMALL_CAP,
        ..default_limits()
    };
    assert!(matches!(
        role_of(&table, "homelab", &limits),
        Err(CliError::TableFile(TrustedFileError::TooLarge))
    ));
    Ok(())
}


#[test]
fn a_parse_error_names_a_position_and_never_document_text() -> TestResult {
    let documents = [
        format!("version: 1\n{MARKER}: 1\n"),
        format!("version: {MARKER}\n"),
        format!("version: 1\nroles: [{MARKER}]\n"),
        format!("version: [{MARKER}\n"),
        format!("&{MARKER} version: 1\n"),
    ];
    documents.iter().try_for_each(|document| -> TestResult {
        let tree = scratch()?;
        let table = table_in(tree.path(), document)?;
        let result = role_result(&table);
        assert!(
            matches!(result, Err(CliError::Table(TableError::Parse { line, .. })) if line >= 1),
            "{document}"
        );
        let text = chain_text(&result.err().ok_or("no error")?);
        assert!(!text.contains(MARKER), "{text}");
        Ok(())
    })
}


#[test]
fn a_parse_error_without_a_location_is_position_zero() -> TestResult {
    let error = serde_saphyr::Error::custom(MARKER);
    let refusal = parse_refusal(&error);
    assert!(matches!(refusal, TableError::Parse { line: 0, column: 0 }));
    assert!(!chain_text(&refusal).contains(MARKER));
    Ok(())
}


#[test]
fn a_parse_error_through_load_roles_has_its_position() -> TestResult {
    let result = load_roles("version: 1\nroles: 5\n", &default_limits());
    assert!(matches!(result, Err(TableError::Parse { line: SECOND_LINE, .. })));
    Ok(())
}


#[test]
fn a_non_utf8_argument_is_a_named_refusal() -> TestResult {
    let tree = scratch()?;
    let arguments = vec![
        OsString::from("render"),
        OsString::from(DEFAULT_TABLE),
        OsString::from_vec(b"home\xfflab".to_vec()),
        OsString::from(tree.path()),
    ];
    let result = run_os(arguments, &os_ops(), &mut Vec::new());
    assert!(matches!(result, Err(CliError::Argument)));
    assert_eq!(fs::read_dir(tree.path())?.count(), 0);
    Ok(())
}


#[test]
fn the_binary_refuses_a_non_utf8_argument_without_panicking() -> TestResult {
    let tree = scratch()?;
    let output = Command::new(env!("CARGO_BIN_EXE_ostyr-fim"))
        .arg("render")
        .arg(DEFAULT_TABLE)
        .arg(OsString::from_vec(b"home\xfflab".to_vec()))
        .arg(tree.path())
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8(output.stderr)?, "ostyr-fim: an argument is not valid UTF-8\n");
    Ok(())
}


#[test]
fn the_binary_refuses_a_symlinked_table_with_the_category_only() -> TestResult {
    let tree = scratch()?;
    let target = table_in(tree.path(), &format!("{MARKER}: root:*:20743\n"))?;
    let link = tree.path().join("link.yaml");
    symlink(&target, &link)?;
    let output = Command::new(env!("CARGO_BIN_EXE_ostyr-fim"))
        .arg("plant")
        .arg(&link)
        .arg("homelab")
        .arg(tree.path().join("planted.tsv"))
        .output()?;
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stderr)?;
    assert!(text.contains("symlink"));
    assert!(!text.contains(MARKER));
    assert!(!tree.path().join("planted.tsv").exists());
    Ok(())
}


#[test]
fn the_homelab_policies_sit_at_the_tetragon_selector_limit_and_under_the_map_limits() -> TestResult {
    let tree = scratch()?;
    let table = table_in(tree.path(), &fs::read_to_string(DEFAULT_TABLE)?)?;
    let role = role_of(&table, "homelab", &default_limits())?;
    let policies = build_policies(&role, &default_limits())?;
    let widest = policies
        .iter()
        .flat_map(|policy| policy.spec.kprobes.iter())
        .map(|probe| probe.selectors.len())
        .max()
        .ok_or("no kprobe")?;
    assert_eq!(widest, KPROBE_SELECTOR_LIMIT);
    assert_eq!(default_limits().max_kprobe_selectors, KPROBE_SELECTOR_LIMIT);
    let tight = Limits {
        max_kprobe_selectors: KPROBE_SELECTOR_LIMIT - 1,
        ..default_limits()
    };
    assert!(build_policies(&role, &tight).is_err());
    let limits = default_limits();
    [
        ("Equal", limits.max_equal_selectors),
        ("Prefix", limits.max_prefix_selectors),
        ("Postfix", limits.max_postfix_selectors),
    ]
    .iter()
    .for_each(|(operator, max)| {
        assert!(policies.iter().all(|policy| string_selectors(policy, operator) <= *max), "{operator}");
    });
    Ok(())
}
