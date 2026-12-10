use crate::common::types::Failure;
use crate::common::types::TestResult;
use crate::support::{
    fixture, generated_name, host, leftovers, long_deadline, own_cgroup_root, params, processes_with, runner_uid, spec, tiny_elf, OPEN_MODE,
};
use connector_manifest::code_dir::{copy_package, create_code_dir, ENTRY_MODE};
use connector_manifest::error::ConnectorError;
use connector_manifest::package::digest_bytes;
use connector_manifest::run::{run_connector, RunHost};
use connector_manifest::writer::{create_private_entry, dd_command, not_addressable, system_writer, verify_entry, WriterHost, DD_ARGUMENTS};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;


const ENTRY: &str = "connector";


const PADDED_BYTES: usize = 2_097_152;


const GROUP_OTHER_BITS: u32 = 0o177;


const ACCESS_MODE_MASK: u32 = 0o3;


const SHORT_DEADLINE_MILLISECONDS: u64 = 300;


const OCTAL: u32 = 8;


const MODE_MASK: u32 = 0o777;


const LOOSE_MODE: u32 = 0o775;


const FILL_MODE: u32 = 0o700;


fn native_bytes(padded: bool) -> Vec<u8> {
    let mut bytes = tiny_elf(br#"{"status":"ok","result":1}"#);
    if padded {
        bytes.resize(PADDED_BYTES, 0);
    }
    bytes
}


fn runner_write_descriptors(entry: &Path) -> Result<usize, Failure> {
    let found = fs::read_dir("/proc/self/fd")?
        .flatten()
        .filter(|descriptor| fs::read_link(descriptor.path()).is_ok_and(|target| target == entry))
        .filter(|descriptor| {
            fs::read_to_string(Path::new("/proc/self/fdinfo").join(descriptor.file_name())).is_ok_and(|info| {
                info.lines()
                    .find_map(|line| line.strip_prefix("flags:"))
                    .and_then(|flags| u32::from_str_radix(flags.trim(), OCTAL).ok())
                    .is_some_and(|flags| flags & ACCESS_MODE_MASK != 0)
            })
        })
        .count();
    Ok(found)
}


fn inspecting(program: &Path, directory: &Path, name: &str) -> Command {
    let entry = directory.join(name);
    assert_eq!(
        runner_write_descriptors(&entry).ok(),
        Some(0),
        "the runner holds a write descriptor on the entry"
    );
    let seen = fs::metadata(&entry)
        .map(|meta| (meta.len(), meta.permissions().mode() & GROUP_OTHER_BITS))
        .ok();
    assert_eq!(seen, Some((0, 0)), "the entry must be empty and private while the writer runs");
    let directory_mode = fs::metadata(directory).map(|meta| meta.permissions().mode() & MODE_MASK).ok();
    assert_eq!(directory_mode, Some(FILL_MODE), "the code directory must be private while it is filled");
    dd_command(program, directory, name)
}


fn other_name(program: &Path, _directory: &Path, _name: &str) -> Command {
    let mut command = Command::new(program);
    command.arg("other-file");
    command
}


fn one_byte(program: &Path, _directory: &Path, name: &str) -> Command {
    let mut command = Command::new(program);
    command
        .arg(format!("of={name}"))
        .args(["conv=nocreat,notrunc", "bs=1", "count=1", "status=none"]);
    command
}


fn hanging(program: &Path, _directory: &Path, _name: &str) -> Command {
    let mut command = Command::new(program);
    command.arg(hang_marker());
    command
}


fn hang_marker() -> String {
    format!("{}.9", std::process::id())
}


fn ignoring(program: &Path, _directory: &Path, _name: &str) -> Command {
    Command::new(program)
}


fn writer(command: connector_manifest::types::WriterFn, program: &str) -> WriterHost {
    WriterHost {
        command,
        program: PathBuf::from(program),
        deadline: Duration::from_secs(long_deadline().as_secs()),
    }
}


fn copy_with(writer_host: &WriterHost, padded: bool) -> Result<(Result<connector_manifest::code_dir::CodeDir, ConnectorError>, usize), Failure> {
    let native = fixture(ENTRY, "native", &native_bytes(padded))?;
    let result = copy_package(
        &native.verified,
        native.package.path(),
        native.code_root.path(),
        runner_uid(),
        generated_name,
        writer_host,
    );
    let count = leftovers(native.code_root.path())?;
    Ok((result, count))
}


fn reason_of(result: Result<connector_manifest::code_dir::CodeDir, ConnectorError>) -> Result<&'static str, Failure> {
    match result {
        Err(ConnectorError::EntryWrite { reason }) => Ok(reason),
        other => Err(format!("not an entry write refusal: {other:?}").into()),
    }
}


#[test]
fn the_runner_holds_no_write_descriptor_on_a_native_entry_while_the_writer_runs() -> TestResult {
    let native = fixture(ENTRY, "native", &native_bytes(false))?;
    let code = copy_package(
        &native.verified,
        native.package.path(),
        native.code_root.path(),
        runner_uid(),
        generated_name,
        &writer(inspecting, "/usr/bin/dd"),
    )?;
    assert_eq!(leftovers(native.code_root.path())?, 1);
    assert_eq!(fs::read(code.path.join(ENTRY))?, native_bytes(false));
    assert_eq!(fs::metadata(code.path.join(ENTRY))?.permissions().mode() & MODE_MASK, ENTRY_MODE);
    assert_eq!(runner_write_descriptors(&code.path.join(ENTRY))?, 0);
    assert_eq!(fs::metadata(&code.path)?.permissions().mode() & MODE_MASK, OPEN_MODE);
    Ok(())
}


#[test]
fn a_writer_that_fails_writes_to_another_name_or_writes_too_little_is_refused() -> TestResult {
    let failing = writer(ignoring, "/bin/false");
    let (failed, failed_left) = copy_with(&failing, false)?;
    assert_eq!(reason_of(failed)?, "the writer did not succeed");
    assert_eq!(failed_left, 0);
    let elsewhere = writer(other_name, "/usr/bin/tee");
    let (moved, _left) = copy_with(&elsewhere, false)?;
    assert_eq!(reason_of(moved)?, "the entry has not the signed size");
    let short = writer(one_byte, "/usr/bin/dd");
    let (little, little_left) = copy_with(&short, false)?;
    assert_eq!(reason_of(little)?, "the entry has not the signed size");
    assert_eq!(little_left, 0);
    Ok(())
}


#[test]
fn a_writer_that_ends_without_reading_a_large_entry_leaves_it_short_and_refused() -> TestResult {
    let lazy = writer(ignoring, "/bin/true");
    let (result, count) = copy_with(&lazy, true)?;
    assert_eq!(reason_of(result)?, "the entry has not the signed size");
    assert_eq!(count, 0);
    Ok(())
}


#[test]
fn a_writer_that_never_ends_is_killed_at_the_deadline_and_no_process_is_left() -> TestResult {
    let sleeper = WriterHost {
        deadline: Duration::from_millis(SHORT_DEADLINE_MILLISECONDS),
        ..writer(hanging, "/bin/sleep")
    };
    let (result, count) = copy_with(&sleeper, false)?;
    assert_eq!(reason_of(result)?, "the writer did not end before its deadline");
    assert_eq!(count, 0);
    assert_eq!(processes_with(&hang_marker())?, 0, "the writer survived");
    Ok(())
}


#[test]
fn a_missing_writer_program_is_a_launch_error_and_nothing_is_left() -> TestResult {
    let missing = writer(ignoring, "/nonexistent/dd");
    let (result, count) = copy_with(&missing, false)?;
    assert!(matches!(result, Err(ConnectorError::Launch(_))), "{result:?}");
    assert_eq!(count, 0);
    Ok(())
}


#[test]
fn the_production_writer_is_dd_with_separate_arguments() -> TestResult {
    let command = dd_command(Path::new("/x/dd"), Path::new("/d"), ENTRY);
    assert_eq!(command.get_program(), OsStr::new("/x/dd"));
    let arguments: Vec<&OsStr> = command.get_args().collect();
    let expected: Vec<String> = std::iter::once("of=connector".to_owned())
        .chain(DD_ARGUMENTS.iter().map(|word| (*word).to_owned()))
        .collect();
    assert_eq!(arguments, expected.iter().map(OsStr::new).collect::<Vec<_>>());
    assert_eq!(system_writer().program, Path::new("/usr/bin/dd"));
    Ok(())
}


fn prepared(bytes: &[u8]) -> Result<(crate::support::Fixture, connector_manifest::code_dir::CodeDir, std::os::fd::OwnedFd), Failure> {
    let native = fixture(ENTRY, "native", &native_bytes(false))?;
    let mut code = create_code_dir(native.code_root.path(), runner_uid(), generated_name)?;
    let held = create_private_entry(&mut code, ENTRY)?;
    fs::write(code.path.join(ENTRY), bytes)?;
    Ok((native, code, held))
}


fn refusal(result: Result<(), ConnectorError>) -> Result<&'static str, Failure> {
    match result {
        Err(ConnectorError::EntryWrite { reason }) => Ok(reason),
        other => Err(format!("not an entry write refusal: {other:?}").into()),
    }
}


#[test]
fn the_entry_is_checked_on_its_handle_for_kind_links_size_name_and_bytes() -> TestResult {
    let bytes = native_bytes(false);
    let expected = digest_bytes(&bytes);
    let (_fixture, code, held) = prepared(&bytes)?;
    verify_entry(&code, &held, ENTRY, &expected)?;
    let directory = code.handle.try_clone()?;
    assert_eq!(
        refusal(verify_entry(&code, &directory, ENTRY, &expected))?,
        "the entry is not a regular file"
    );
    fs::hard_link(code.path.join(ENTRY), code.path.join("second"))?;
    assert_eq!(refusal(verify_entry(&code, &held, ENTRY, &expected))?, "the entry has more than one link");
    fs::remove_file(code.path.join("second"))?;
    let mut longer = expected.clone();
    longer.size += 1;
    assert_eq!(refusal(verify_entry(&code, &held, ENTRY, &longer))?, "the entry has not the signed size");
    let mut other = expected.clone();
    other.sha256 = "0".repeat(other.sha256.len());
    assert_eq!(refusal(verify_entry(&code, &held, ENTRY, &other))?, "the entry has not the signed bytes");
    fs::rename(code.path.join(ENTRY), code.path.join("moved"))?;
    fs::write(code.path.join(ENTRY), &bytes)?;
    assert_eq!(
        refusal(verify_entry(&code, &held, ENTRY, &expected))?,
        "the entry name leads to another file"
    );
    fs::remove_file(code.path.join(ENTRY))?;
    assert!(matches!(verify_entry(&code, &held, ENTRY, &expected), Err(ConnectorError::Io { .. })));
    fs::remove_file(code.path.join("moved"))?;
    Ok(())
}


#[test]
fn an_existing_entry_name_is_never_reused() -> TestResult {
    let (_fixture, mut code, _held) = prepared(b"x")?;
    assert!(create_private_entry(&mut code, ENTRY).is_err());
    Ok(())
}


fn native_run(changed: RunHost) -> Result<ConnectorError, Failure> {
    let native = fixture(ENTRY, "native", &native_bytes(false))?;
    let parent = own_cgroup_root()?;
    let value = params("{}")?;
    let result = run_connector(&spec(&native, &parent.path, long_deadline(), &value), &changed);
    assert_eq!(leftovers(native.code_root.path())?, 0);
    assert_eq!(fs::read_dir(&parent.path)?.flatten().filter(|entry| entry.path().is_dir()).count(), 0);
    result.err().ok_or_else(|| "the run was not refused".into())
}


#[test]
fn a_failing_writer_stops_a_run_before_any_cgroup_or_process_exists() -> TestResult {
    let refused = native_run(RunHost {
        writer: writer(ignoring, "/bin/false"),
        ..host()
    })?;
    assert!(matches!(refused, ConnectorError::EntryWrite { .. }), "{refused:?}");
    Ok(())
}


#[test]
fn a_missing_or_untrusted_dd_is_refused_before_anything_is_copied() -> TestResult {
    let refused = native_run(RunHost {
        writer: writer(dd_command, "/nonexistent/dd"),
        ..host()
    })?;
    assert!(matches!(refused, ConnectorError::Io { .. }), "{refused:?}");
    let directory = tempfile::tempdir()?;
    let loose = directory.path().join("dd");
    fs::copy("/usr/bin/dd", &loose)?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(LOOSE_MODE))?;
    let untrusted = native_run(RunHost {
        writer: writer(dd_command, &loose.display().to_string()),
        ..host()
    })?;
    assert!(matches!(untrusted, ConnectorError::Invalid { field: "program" }), "{untrusted:?}");
    Ok(())
}


#[test]
fn a_size_beyond_the_address_space_is_a_fixed_refusal() -> TestResult {
    let refused = u8::try_from(u64::MAX).err().map(not_addressable);
    assert!(matches!(refused, Some(ConnectorError::EntryWrite { reason }) if reason == "the entry size is not addressable"));
    Ok(())
}
