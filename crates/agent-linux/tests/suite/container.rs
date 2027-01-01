use crate::types::TestResult;
use agent_linux::container::{
    is_container_id, lookup_container, parse_cgroup, path_container, Container, Lookup, MAX_CGROUP_FILE_BYTES, RUNTIME_PREFIXES,
};
use agent_linux::kill::read_proc_file;
use rustix::process::Pid;
use std::io;


const FULL_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const SHOWN_ID: &str = "0123456789ab";


const RUNTIME_COUNT: usize = 4;


const EXPECTED_CAP: usize = 4096;


const SCOPE_ONLY: u32 = 7;


const GONE_PID: u32 = 8;


const SRCH_PID: u32 = 9;


const DENIED_PID: u32 = 10;


const HUGE_PID: u32 = 11;


const CAP_PID: u32 = 12;


const HOST_LINE: &str = "0::/user.slice/user-1000.slice/session-3.scope\n";


fn scope_line(prefix: &str) -> String {
    format!("0::/system.slice/{prefix}{FULL_ID}.scope\n")
}


fn found(runtime: &'static str) -> Option<Container> {
    Some(Container {
        id: SHOWN_ID.to_owned(),
        runtime,
        full_id: None,
        name: None,
    })
}


fn fake_read(pid: Pid, _name: &str, cap: usize) -> io::Result<Vec<u8>> {
    match pid.as_raw_nonzero().get().unsigned_abs() {
        SCOPE_ONLY => Ok(scope_line("docker-").into_bytes()),
        GONE_PID => Err(io::Error::from(io::ErrorKind::NotFound)),
        SRCH_PID => Err(io::Error::from_raw_os_error(rustix::io::Errno::SRCH.raw_os_error())),
        DENIED_PID => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        HUGE_PID => Ok(vec![b'x'; cap + 1]),
        CAP_PID if cap == MAX_CGROUP_FILE_BYTES => Ok(scope_line("crio-").into_bytes()),
        CAP_PID => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        _ => Ok(HOST_LINE.as_bytes().to_vec()),
    }
}


#[test]
fn every_runtime_scope_gives_its_id_and_runtime() -> TestResult {
    assert_eq!(parse_cgroup(scope_line("docker-").as_bytes()), found("docker"));
    assert_eq!(parse_cgroup(scope_line("cri-containerd-").as_bytes()), found("containerd"));
    assert_eq!(parse_cgroup(scope_line("crio-").as_bytes()), found("cri-o"));
    assert_eq!(parse_cgroup(scope_line("libpod-").as_bytes()), found("podman"));
    assert_eq!(RUNTIME_PREFIXES.len(), RUNTIME_COUNT);
    Ok(())
}


#[test]
fn a_bare_id_counts_only_under_the_docker_cgroup() -> TestResult {
    assert_eq!(path_container(&format!("/docker/{FULL_ID}")), found("docker"));
    assert_eq!(path_container(&format!("/other/{FULL_ID}")), None);
    assert_eq!(path_container(FULL_ID), None);
    Ok(())
}


#[test]
fn the_host_and_odd_shapes_give_no_container() -> TestResult {
    assert_eq!(parse_cgroup(HOST_LINE.as_bytes()), None);
    assert_eq!(
        parse_cgroup(format!("0::/system.slice/docker-{FULL_ID}.scope/init.scope\n").as_bytes()),
        None
    );
    assert_eq!(parse_cgroup(format!("0::/docker-{FULL_ID}.scope/app\n").as_bytes()), None);
    assert_eq!(
        parse_cgroup(format!("0::/system.slice/docker-{}.scope\n", FULL_ID.to_uppercase()).as_bytes()),
        None
    );
    let short = FULL_ID.get(1..).ok_or("short id")?;
    assert_eq!(parse_cgroup(format!("0::/system.slice/docker-{short}.scope\n").as_bytes()), None);
    assert_eq!(parse_cgroup(format!("0::/system.slice/docker-{FULL_ID}.service\n").as_bytes()), None);
    assert_eq!(parse_cgroup(format!("0::/system.slice/mystery-{FULL_ID}.scope\n").as_bytes()), None);
    assert_eq!(parse_cgroup(format!("not a cgroup line {FULL_ID}\n").as_bytes()), None);
    assert_eq!(parse_cgroup(b"\xff\xfe\n0::/\xff\n"), None);
    assert_eq!(parse_cgroup(b""), None);
    assert!(is_container_id(FULL_ID));
    assert!(!is_container_id(&format!("{FULL_ID}0")));
    assert!(!is_container_id(&FULL_ID.replace('a', "g")));
    Ok(())
}


#[test]
fn a_version_one_file_gives_the_first_hierarchy_that_names_a_container() -> TestResult {
    let text =
        format!("12:cpu,cpuacct:/user.slice\n4:memory:/system.slice/libpod-{FULL_ID}.scope\n1:name=systemd:/system.slice/docker-{FULL_ID}.scope\n");
    assert_eq!(parse_cgroup(text.as_bytes()), found("podman"));
    Ok(())
}


#[test]
fn a_lookup_names_what_it_found() -> TestResult {
    assert_eq!(
        lookup_container(fake_read, SCOPE_ONLY),
        Lookup::Found(Container {
            id: SHOWN_ID.to_owned(),
            runtime: "docker",
            full_id: None,
            name: None,
        })
    );
    assert_eq!(lookup_container(fake_read, 1), Lookup::Absent);
    assert_eq!(lookup_container(fake_read, GONE_PID), Lookup::Gone);
    assert_eq!(lookup_container(fake_read, SRCH_PID), Lookup::Gone);
    assert_eq!(lookup_container(fake_read, DENIED_PID), Lookup::Unreadable);
    assert_eq!(lookup_container(fake_read, HUGE_PID), Lookup::Unreadable);
    assert_eq!(lookup_container(fake_read, 0), Lookup::Unreadable);
    assert_eq!(lookup_container(fake_read, u32::MAX), Lookup::Unreadable);
    Ok(())
}


#[test]
fn the_read_is_capped_at_4096_bytes() -> TestResult {
    assert_eq!(MAX_CGROUP_FILE_BYTES, EXPECTED_CAP);
    assert_eq!(
        lookup_container(fake_read, CAP_PID),
        Lookup::Found(Container {
            id: SHOWN_ID.to_owned(),
            runtime: "cri-o",
            full_id: None,
            name: None,
        })
    );
    Ok(())
}


#[test]
fn the_real_proc_read_of_this_process_is_found_or_absent() -> TestResult {
    let lookup = lookup_container(read_proc_file, std::process::id());
    assert!(matches!(lookup, Lookup::Found(_) | Lookup::Absent), "{lookup:?}");
    Ok(())
}
