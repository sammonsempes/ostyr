use crate::types::TestResult;
use agent_linux::capabilities::read_bounded;
use agent_linux::disks::open_table;
use agent_linux::error::CapabilityError;
use agent_linux::hostmetrics::{list_names, parse_hostname, path_exists, read_identity, statvfs_path};
use agent_linux::metrics::{metrics_round, IDENTITY_REFRESH_SECONDS};
use agent_linux::model::{HostIdentity, MetricsEnv, MetricsMemory, MetricsSettings, SourceSettings};
use agent_linux::types::SpoolLock;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use tempfile::{tempdir, TempDir};


const ENVELOPE_LIMIT: usize = 1_048_576;


const LINE_LIMIT: usize = 1_000_000;


const BIG_SPOOL: u64 = 1_000_000;


const MAX_NAME: usize = 64;


const MIB: usize = 1_048_576;


const LONGER_BY_TWO: usize = 2;


const NEARLY_ONE_HOUR: u64 = IDENTITY_REFRESH_SECONDS - 1;


const SMALL_LINE: u64 = 2_048;


const OS_RELEASE: &str = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n";


fn root_with(hostname: &[u8], os_release: &[u8]) -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("proc/sys/kernel"))?;
    fs::create_dir_all(dir.path().join("etc"))?;
    fs::write(dir.path().join("proc/sys/kernel/hostname"), hostname)?;
    fs::write(dir.path().join("etc/os-release"), os_release)?;
    Ok(dir)
}


fn identity_of(hostname: &[u8], os_release: &[u8]) -> Result<HostIdentity, Box<dyn std::error::Error>> {
    let dir = root_with(hostname, os_release)?;
    Ok(read_identity(dir.path(), read_bounded))
}


fn env_of(root: &Path, spool: &Path) -> MetricsEnv {
    MetricsEnv {
        spawn: agent_channel::blocking::spawn_named,
        root: root.to_path_buf(),
        spool: spool.to_path_buf(),
        sending: root.join("sending"),
        lock: SpoolLock::default(),
        line_limit: LINE_LIMIT,
        read: read_bounded,
        stat: statvfs_path,
        table: open_table,
        exists: path_exists,
        list: list_names,
    }
}


fn round(env: &MetricsEnv, memory: &MetricsMemory, now: u64) -> Result<MetricsMemory, Box<dyn std::error::Error>> {
    let settings = MetricsSettings {
        mounts: Vec::new(),
        all_disks: false,
        ..MetricsSettings::default()
    };
    let source = SourceSettings {
        max_spool_bytes: BIG_SPOOL,
        ..SourceSettings::default()
    };
    Ok(metrics_round(env, &settings, &source, memory, now)?.1)
}


fn lines(spool: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(spool)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<Value>, _>>()?)
}


#[test]
fn a_clean_host_has_every_field_and_its_line_passes_the_envelope_check() -> TestResult {
    let dir = root_with(b"web-01.example\n", OS_RELEASE.as_bytes())?;
    let spool = dir.path().join("spool");
    round(&env_of(dir.path(), &spool), &MetricsMemory::default(), 0)?;
    let line = lines(&spool)?.into_iter().next().ok_or("no line")?;
    assert_eq!(line.pointer("/host/name"), Some(&Value::from("web-01.example")));
    assert_eq!(line.pointer("/host/hostname"), Some(&Value::from("web-01.example")));
    assert_eq!(line.pointer("/host/os/type"), Some(&Value::from("linux")));
    assert_eq!(line.pointer("/host/os/name"), Some(&Value::from("Ubuntu")));
    assert_eq!(line.pointer("/host/os/version"), Some(&Value::from("24.04")));
    assert_eq!(line.pointer("/host/os/platform"), Some(&Value::from("ubuntu")));
    assert!(line.pointer("/host/ip").is_none());
    let mut stamped = line;
    let object = stamped.as_object_mut().ok_or("not an object")?;
    object.insert("@timestamp".to_owned(), Value::from("2026-11-29T10:00:00Z"));
    object.insert("ecs".to_owned(), serde_json::json!({"version": "8.11"}));
    let text = stamped.to_string();
    assert!(siem_ingest::parse::check_message(text.as_bytes(), ENVELOPE_LIMIT).is_ok());
    Ok(())
}


#[test]
fn a_hostname_outside_rfc_1123_is_omitted() -> TestResult {
    let refused: Vec<Vec<u8>> = vec![
        b"bad\x1b[31mhost\n".to_vec(),
        b"bad\nhost\n".to_vec(),
        b"a".repeat(MAX_NAME + 1),
        b"a\0b\n".to_vec(),
        b"-leading\n".to_vec(),
        b".leading\n".to_vec(),
        b"\n".to_vec(),
        b"under_score\n".to_vec(),
        b"\xff\xfe\n".to_vec(),
        b"a".repeat(MAX_NAME + LONGER_BY_TWO),
    ];
    for name in &refused {
        assert_eq!(identity_of(name, OS_RELEASE.as_bytes())?.name, None);
    }
    let longest = "a".repeat(MAX_NAME);
    assert_eq!(parse_hostname(&longest), Some(longest.clone()));
    assert_eq!(identity_of(longest.as_bytes(), b"")?.name, Some(longest));
    Ok(())
}


#[test]
fn os_release_values_are_checked_one_by_one() -> TestResult {
    let hostile = "ID=ubuntu\nNAME=\"Evil\x1b[0m\"\nVERSION_ID='$(id)'\n";
    let found = identity_of(b"h\n", hostile.as_bytes())?;
    assert_eq!(found.os_id.as_deref(), Some("ubuntu"));
    assert_eq!(found.os_name, None);
    assert_eq!(found.os_version.as_deref(), Some("$(id)"));
    let duplicated = identity_of(b"h\n", b"ID=a\nID=b\nNAME=n\n")?;
    assert_eq!((duplicated.os_id, duplicated.os_name.as_deref()), (None, Some("n")));
    let long = format!("NAME={}\nVERSION_ID={}\nID=\"\"\n", "n".repeat(MAX_NAME + 1), "v".repeat(MAX_NAME));
    let limited = identity_of(b"h\n", long.as_bytes())?;
    assert_eq!((limited.os_name, limited.os_id), (None, None));
    assert_eq!(limited.os_version, Some("v".repeat(MAX_NAME)));
    let unicode = identity_of(b"h\n", "NAME=Caf\u{e9}\n".as_bytes())?;
    assert_eq!(unicode.os_name, None);
    let unquoted = identity_of(b"h\n", b"NAME=\"half\nVERSION_ID=\"x\n")?;
    assert_eq!(unquoted.os_name.as_deref(), Some("\"half"));
    Ok(())
}


#[test]
fn an_oversized_a_special_or_a_missing_os_release_gives_no_os_fields_and_a_small_line() -> TestResult {
    let mut big = OS_RELEASE.as_bytes().to_vec();
    big.resize(MIB, b'x');
    let dir = root_with(b"h\n", &big)?;
    let spool = dir.path().join("spool");
    round(&env_of(dir.path(), &spool), &MetricsMemory::default(), 0)?;
    let line = lines(&spool)?.into_iter().next().ok_or("no line")?;
    assert!(line.pointer("/host/os/name").is_none());
    assert_eq!(line.pointer("/host/os/type"), Some(&Value::from("linux")));
    assert!(fs::metadata(&spool)?.len() < SMALL_LINE);

    let zero = root_with(b"h\n", b"")?;
    fs::remove_file(zero.path().join("etc/os-release"))?;
    symlink("/dev/zero", zero.path().join("etc/os-release"))?;
    assert_eq!(read_identity(zero.path(), read_bounded).os_name, None);

    let fifo = root_with(b"h\n", b"")?;
    fs::remove_file(fifo.path().join("etc/os-release"))?;
    mknodat(CWD, fifo.path().join("etc/os-release"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(read_identity(fifo.path(), read_bounded).name.as_deref(), Some("h"));

    let absent = root_with(b"h\n", b"")?;
    fs::remove_file(absent.path().join("etc/os-release"))?;
    assert_eq!(read_identity(absent.path(), read_bounded).os_id, None);
    Ok(())
}


#[test]
fn a_fifo_a_device_and_a_directory_are_not_regular_files() -> TestResult {
    let dir = tempdir()?;
    mknodat(CWD, dir.path().join("fifo"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    symlink("/dev/zero", dir.path().join("zero"))?;
    for name in ["fifo", "zero", "."] {
        assert!(matches!(
            read_bounded(&dir.path().join(name), MAX_NAME as u64),
            Err(CapabilityError::NotRegular(_))
        ));
    }
    Ok(())
}


#[test]
fn the_identity_is_read_at_start_and_then_at_most_once_an_hour() -> TestResult {
    let dir = root_with(b"first\n", OS_RELEASE.as_bytes())?;
    let spool = dir.path().join("spool");
    let env = env_of(dir.path(), &spool);
    let start = round(&env, &MetricsMemory::default(), 0)?;
    fs::write(dir.path().join("proc/sys/kernel/hostname"), b"second\n")?;
    let same = round(&env, &start, NEARLY_ONE_HOUR)?;
    let backwards = round(&env, &same, 0)?;
    let refreshed = round(&env, &backwards, IDENTITY_REFRESH_SECONDS)?;
    let names: Vec<Option<String>> = lines(&spool)?
        .iter()
        .map(|line| line.pointer("/host/name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let expected = ["first", "first", "first", "second"].map(|name| Some(name.to_owned()));
    assert_eq!(names, expected);
    assert_eq!(refreshed.identity_read_at, Some(IDENTITY_REFRESH_SECONDS));
    Ok(())
}
