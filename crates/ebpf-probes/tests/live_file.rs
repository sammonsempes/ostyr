#![cfg(feature = "ebpf-live-test")]

use ebpf_probes::drain::{DrainReport, KernelDropped, RecursionMisses, FILE_RING_BYTES, FILE_RING_ENTRY_BYTES, MAX_DRAIN_PER_POLL};
use ebpf_probes::loader::{attach_probes, drain_exec, drain_probes, prepare_exec_probe_from_bytes, Probe, ProbeDrained};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::record::FileRecord;
use ebpf_probes::shape::{CGROUP_PROBE, EXEC_PROBE, FILE_PROBE, PROBE_TABLE};
use std::error::Error;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};


const O_WRONLY: u32 = 0o1;


const O_CREAT: u32 = 0o100;


const O_TRUNC: u32 = 0o1000;


const O_PATH: u32 = 0o10000000;


/// More opens than the file ring holds.
const STORM_OPENS: usize = 40_000;


/// More opens than the exec cap of one poll, fewer than the file ring holds.
const BURST_OPENS: usize = 5000;


/// The write opens the rest of a quiet lab machine may add during a storm.
const FOREIGN_OPENS: usize = 200;


/// The records a user's opens may leave in the ring before the part kept for root: the one that passes three quarters is still taken.
const USER_PART_RECORDS: usize = (FILE_RING_BYTES - FILE_RING_BYTES / ROOT_PART) / FILE_RING_ENTRY_BYTES + 1;


const ROOT_PART: usize = 4;


/// Opens by root during a user's flood, one a file.
const ROOT_OPENS: usize = 300;


/// The bit of the second open an overlay makes, of the real file under it, whoever wrote.
const FMODE_NOACCOUNT: u32 = 0x2000_0000;


/// Records of one write open on an overlay.
const OVERLAY_RECORDS: usize = 2;


/// More opens than the part of the ring kept for root holds.
const ROOT_STORM_OPENS: usize = 10_000;


const OPEN_LOOP: &str = "import os,sys\nfor _ in range(int(sys.argv[1])): os.close(os.open(sys.argv[2], 0o101))";


const RACE_OPENS: usize = 800;


/// Runs allowed for the flipper to land inside the opener's window on a 2 vCPU guest; every run still checks all its records.
const RACE_ATTEMPTS: usize = 5;


const DEEP_LEVELS: u32 = 7;


const SCRATCH: &str = "/tmp/t919b-live";


const TRUE_BINARY: &str = "/usr/bin/true";


const IA32_BINARY: &str = "/opt/t919/ia32_open";


const UNPRIVILEGED_ID: u32 = 1000;


const WRITES_EXPECTED: usize = 2;


/// Kernels whose release starts so predate io_uring (5.1): the helper's setup call fails there and the test names it.
const PRE_IO_URING_PREFIX: &str = "4.";


/// The one kernel measured without `FMODE_CREATED` at `security_file_open`.
const RHEL_8_PREFIX: &str = "4.18.";


const HELPER: &str = include_str!("live_helper.py");


struct Run {
    pid: u32,
    code: Option<i32>,
    output: String,
}


fn probe() -> Result<Probe, Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut loaded = prepare_exec_probe_from_bytes(&bytes, 0)?;
    attach_probes(&mut loaded)?;
    assert!(loaded.unavailable.is_empty(), "{:?}", loaded.unavailable);
    Ok(loaded)
}


fn file_records(loaded: &mut Probe) -> Result<Vec<FileRecord>, Box<dyn Error>> {
    let drains = drain_probes(loaded, MAX_DRAIN_PER_POLL);
    let names: Vec<&str> = drains.iter().map(|entry| entry.name).collect();
    assert_eq!(names, [EXEC_PROBE.name, FILE_PROBE.name, CGROUP_PROBE.name]);
    let records = drains.into_iter().find_map(|entry| match entry.drained {
        ProbeDrained::File(drained) => Some(drained.records),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    });
    Ok(records.ok_or("no file drain")?)
}


fn scratch(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let directory = Path::new(SCRATCH).join(name);
    if directory.exists() {
        std::fs::remove_dir_all(&directory)?;
    }
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}


fn run(command: &mut Command) -> Result<Run, Box<dyn Error>> {
    let child = command.stdout(Stdio::piped()).spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    Ok(Run {
        pid,
        code: output.status.code(),
        output: String::from_utf8_lossy(&output.stdout).to_string(),
    })
}


fn helper_command(mode: &str, arguments: &[&str]) -> Command {
    let mut command = Command::new("python3");
    command.arg("-I").arg("-c").arg(HELPER).arg(mode).args(arguments);
    command
}


fn helper(mode: &str, arguments: &[&str]) -> Result<Run, Box<dyn Error>> {
    run(&mut helper_command(mode, arguments))
}


fn identity(run: &Run) -> Result<(u32, u64), Box<dyn Error>> {
    let line = run.output.lines().next().ok_or("helper printed nothing")?;
    let mut fields = line.split_whitespace();
    let device: u32 = fields.next().ok_or("no device")?.parse()?;
    let inode: u64 = fields.next().ok_or("no inode")?.parse()?;
    Ok((device, inode))
}


fn by_pid(records: &[FileRecord], pid: u32) -> Vec<&FileRecord> {
    records.iter().filter(|record| record.pid == pid).collect()
}


fn kernel_release() -> Result<String, Box<dyn Error>> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/osrelease")?.trim().to_string())
}


fn mount_namespace_of_self() -> Result<u32, Box<dyn Error>> {
    let link = std::fs::read_link("/proc/self/ns/mnt")?;
    let text = link.to_string_lossy().to_string();
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    Ok(digits.parse()?)
}


#[test]
fn touch_and_tee_make_two_write_records_and_a_cat_makes_none() -> Result<(), Box<dyn Error>> {
    let target = scratch("three-ops")?.join("f");
    let text = target.to_string_lossy().to_string();
    let mut loaded = probe()?;
    Command::new("touch").arg(&target).status()?;
    Command::new("tee").arg(&target).stdin(Stdio::null()).stdout(Stdio::null()).status()?;
    Command::new("cat").arg(&target).status()?;
    let ours: Vec<FileRecord> = file_records(&mut loaded)?.into_iter().filter(|record| record.path == text).collect();
    assert_eq!(ours.len(), WRITES_EXPECTED, "{ours:?}");
    assert!(ours.iter().all(|record| !record.too_long && !record.path_error && !record.unlinked));
    Ok(())
}


#[test]
fn a_read_only_open_never_reaches_the_ring() -> Result<(), Box<dyn Error>> {
    let mut loaded = probe()?;
    let run = helper("write", &["/etc/hostname", "0"])?;
    let records = file_records(&mut loaded)?;
    assert!(by_pid(&records, run.pid).is_empty(), "{records:?}");
    Ok(())
}


#[test]
fn open_creat_openat_and_openat2_are_each_recorded_with_the_real_path() -> Result<(), Box<dyn Error>> {
    let directory = scratch("entries")?;
    let mut loaded = probe()?;
    let run = helper("opens", &[&directory.to_string_lossy()])?;
    let records = file_records(&mut loaded)?;
    let paths: Vec<String> = by_pid(&records, run.pid).iter().map(|record| record.path.clone()).collect();
    let expected: Vec<String> = ["e-open", "e-creat", "e-openat", "e-openat2"]
        .iter()
        .map(|name| directory.join(name).to_string_lossy().to_string())
        .collect();
    assert_eq!(paths, expected);
    Ok(())
}


#[test]
fn a_32_bit_process_using_int_0x80_is_recorded() -> Result<(), Box<dyn Error>> {
    let directory = scratch("ia32")?;
    let mut loaded = probe()?;
    let names = ["a-openat", "b-open", "c-creat"].map(|name| directory.join(name).to_string_lossy().to_string());
    let run = run(Command::new(IA32_BINARY).args(&names))?;
    let records = file_records(&mut loaded)?;
    let paths: Vec<String> = by_pid(&records, run.pid).iter().map(|record| record.path.clone()).collect();
    assert_eq!(paths, names, "{records:?}");
    Ok(())
}


#[test]
fn an_io_uring_openat_is_recorded() -> Result<(), Box<dyn Error>> {
    let target = scratch("uring")?.join("u");
    let mut loaded = probe()?;
    let run = helper("uring", &[&target.to_string_lossy()])?;
    let release = kernel_release()?;
    let io_uring_absent = release.starts_with(PRE_IO_URING_PREFIX);
    assert!(
        run.code == Some(0) || io_uring_absent,
        "io_uring unavailable on kernel {release} (helper exit {:?}): the sysctl kernel.io_uring_disabled must be 0",
        run.code
    );
    let records = file_records(&mut loaded)?;
    let paths: Vec<&str> = records
        .iter()
        .filter(|record| record.pid == run.pid)
        .map(|record| record.path.as_str())
        .collect();
    let expected: Vec<String> = if run.code == Some(0) {
        vec![target.to_string_lossy().to_string()]
    } else {
        Vec::new()
    };
    assert_eq!(paths, expected, "{records:?}");
    Ok(())
}


fn race_once(directory: &Path) -> Result<usize, Box<dyn Error>> {
    let mut loaded = probe()?;
    let run = helper("race", &[&directory.to_string_lossy(), &RACE_OPENS.to_string()])?;
    let records = file_records(&mut loaded)?;
    let seen: Vec<&str> = run.output.lines().collect();
    let recorded: Vec<&str> = records
        .iter()
        .filter(|record| record.pid == run.pid)
        .map(|record| record.path.as_str())
        .collect();
    assert_eq!(seen.len(), RACE_OPENS);
    assert_eq!(recorded, seen);
    Ok(seen.iter().filter(|path| path.ends_with("race-b")).count())
}


#[test]
fn a_second_process_rewriting_the_path_buffer_never_changes_what_a_record_names() -> Result<(), Box<dyn Error>> {
    let directory = scratch("race")?;
    let mixed = (0..RACE_ATTEMPTS).find_map(|_| match race_once(&directory) {
        Ok(flipped) if flipped > 0 && flipped < RACE_OPENS => Some(Ok(flipped)),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    });
    assert!(
        mixed.transpose()?.is_some(),
        "the buffer never changed under the opener in {RACE_ATTEMPTS} runs"
    );
    Ok(())
}


#[test]
fn an_untouched_file_backed_page_as_the_path_buffer_gives_the_real_path() -> Result<(), Box<dyn Error>> {
    let directory = scratch("filebacked")?;
    let mut loaded = probe()?;
    let run = helper("filebacked", &[&directory.to_string_lossy()])?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, run.pid);
    let expected = directory.join("fb-target").to_string_lossy().to_string();
    assert!(mine.iter().any(|record| record.path == expected && !record.path_error), "{mine:?}");
    Ok(())
}


#[test]
fn a_path_over_256_bytes_is_flagged_with_an_empty_field_and_names_the_file_by_device_and_inode() -> Result<(), Box<dyn Error>> {
    let directory = scratch("deep")?;
    let mut loaded = probe()?;
    let run = helper("longname", &[&directory.to_string_lossy(), &DEEP_LEVELS.to_string()])?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, run.pid);
    let leaf: Vec<&&FileRecord> = mine.iter().filter(|record| record.too_long).collect();
    assert_eq!(leaf.len(), 1, "{mine:?}");
    assert!(leaf.iter().all(|record| record.path.is_empty() && !record.path_error));
    let (device, inode) = identity(&run)?;
    assert!(
        leaf.iter().all(|record| record.inode == inode && record.device == device),
        "{leaf:?} {device} {inode}"
    );
    Ok(())
}


#[test]
fn o_tmpfile_is_flagged_unlinked_and_a_file_named_deleted_is_not() -> Result<(), Box<dyn Error>> {
    let directory = scratch("tmpfile")?;
    let mut loaded = probe()?;
    let run = helper("tmpfile", &[&directory.to_string_lossy()])?;
    let named = directory.join("x (deleted)");
    std::fs::write(&named, b"")?;
    let second = helper("write", &[&named.to_string_lossy(), &(O_WRONLY | O_CREAT).to_string()])?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, run.pid);
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(mine.iter().all(|record| record.unlinked));
    let (device, inode) = identity(&run)?;
    let linked = std::fs::metadata(directory.join("linked"));
    assert!(linked.is_ok());
    assert!(mine.iter().all(|record| record.inode == inode && record.device == device));
    let other = by_pid(&records, second.pid);
    assert_eq!(other.len(), 1, "{other:?}");
    assert!(other
        .iter()
        .all(|record| !record.unlinked && record.path.ends_with("x (deleted)") && !record.too_long && !record.path_error));
    Ok(())
}


#[test]
fn write_intent_covers_truncate_and_create_and_leaves_read_and_path_opens_out() -> Result<(), Box<dyn Error>> {
    let directory = scratch("intent")?;
    let existing = directory.join("existing");
    std::fs::write(&existing, b"data")?;
    let fresh = directory.join("fresh");
    let path_only = directory.join("path-only");
    std::fs::write(&path_only, b"data")?;
    let mut loaded = probe()?;
    let truncate = helper("write", &[&existing.to_string_lossy(), &O_TRUNC.to_string()])?;
    let create_new = helper("write", &[&fresh.to_string_lossy(), &O_CREAT.to_string()])?;
    let create_old = helper("write", &[&existing.to_string_lossy(), &O_CREAT.to_string()])?;
    let path_flag = helper("write", &[&path_only.to_string_lossy(), &(O_PATH | O_WRONLY).to_string()])?;
    let records = file_records(&mut loaded)?;
    assert_eq!(by_pid(&records, truncate.pid).len(), 1, "{records:?}");
    let created = by_pid(&records, create_new.pid).len();
    assert_eq!(
        created,
        if loaded.create_unseen { 0 } else { 1 },
        "create_unseen {}: {records:?}",
        loaded.create_unseen
    );
    assert!(by_pid(&records, create_old.pid).is_empty(), "{records:?}");
    assert!(by_pid(&records, path_flag.pid).is_empty(), "{records:?}");
    Ok(())
}


#[test]
fn the_create_unseen_flag_is_true_on_the_rhel_8_kernel_and_false_on_every_other_lab_kernel() -> Result<(), Box<dyn Error>> {
    let loaded = probe()?;
    let release = kernel_release()?;
    assert_eq!(loaded.create_unseen, release.starts_with(RHEL_8_PREFIX), "kernel {release}");
    Ok(())
}


#[test]
fn a_denied_open_is_not_recorded_and_the_next_allowed_open_is() -> Result<(), Box<dyn Error>> {
    let directory = scratch("denied")?;
    let denied = directory.join("denied");
    let allowed = directory.join("allowed");
    std::fs::write(&denied, b"")?;
    std::fs::write(&allowed, b"")?;
    let mut loaded = probe()?;
    let run = helper(
        "fanotify",
        &[&denied.to_string_lossy(), &allowed.to_string_lossy(), &directory.to_string_lossy()],
    )?;
    assert!(run.output.contains("refused"), "{}", run.output);
    let records = file_records(&mut loaded)?;
    let paths: Vec<&str> = records.iter().map(|record| record.path.as_str()).collect();
    let denied_text = denied.to_string_lossy().to_string();
    let allowed_text = allowed.to_string_lossy().to_string();
    assert_eq!(paths.contains(&denied_text.as_str()), fanotify_runs_after_the_hook()?, "{paths:?}");
    assert!(paths.contains(&allowed_text.as_str()), "{paths:?}");
    Ok(())
}


const FIRST_RELEASE_WITH_OPEN_PERM_AFTER_THE_HOOK: (u32, u32) = (6, 12);


fn fanotify_runs_after_the_hook() -> Result<bool, Box<dyn Error>> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let mut numbers = release.trim().split(['.', '-']).map(|part| part.parse::<u32>());
    let major = numbers.next().ok_or("no major")??;
    let minor = numbers.next().ok_or("no minor")??;
    Ok((major, minor) >= FIRST_RELEASE_WITH_OPEN_PERM_AFTER_THE_HOOK)
}


const APPARMOR_DIRECTORY: &str = "/sys/kernel/security/apparmor";


const SELINUX_ENFORCE: &str = "/sys/fs/selinux/enforce";


const NO_LSM_MARKER: &str = "LIVE_ALLOW_NO_LSM";


const DENY_SCRIPT: &str =
    "import sys\ntry:\n    open(sys.argv[1], 'w')\nexcept OSError as error:\n    print('refused', error.errno)\nopen(sys.argv[2], 'w')\n";


const PYTHON_BINARY: &str = "/usr/bin/python3";


fn assert_denied_not_recorded(records: &[FileRecord], run: &Run, denied: &Path, allowed: &Path) {
    let denied_text = denied.to_string_lossy().to_string();
    let allowed_text = allowed.to_string_lossy().to_string();
    assert!(run.output.contains("refused 13"), "{}", run.output);
    assert!(records.iter().all(|record| record.path != denied_text), "{records:?}");
    assert!(records.iter().any(|record| record.path == allowed_text), "{records:?}");
}


fn apparmor_denial() -> Result<(), Box<dyn Error>> {
    let directory = scratch("lsm")?;
    let denied = directory.join("denied");
    let allowed = directory.join("allowed");
    let profile = directory.join("profile");
    std::fs::write(
        &profile,
        format!(
            "profile t919deny {{\n  file,\n  capability,\n  deny {} w,\n}}\n",
            denied.to_string_lossy()
        ),
    )?;
    assert!(Command::new("apparmor_parser").arg("-r").arg(&profile).status()?.success());
    let mut loaded = probe()?;
    let run = run(Command::new("aa-exec")
        .args(["-p", "t919deny", "--", "python3", "-I", "-c", DENY_SCRIPT])
        .arg(&denied)
        .arg(&allowed))?;
    let records = file_records(&mut loaded)?;
    Command::new("apparmor_parser").arg("-R").arg(&profile).status()?;
    assert_denied_not_recorded(&records, &run, &denied, &allowed);
    Ok(())
}


fn label(context_type: &str, path: &Path) -> Result<(), Box<dyn Error>> {
    assert!(
        Command::new("chcon").args(["-t", context_type]).arg(path).status()?.success(),
        "chcon {context_type}"
    );
    Ok(())
}


fn selinux_denial() -> Result<(), Box<dyn Error>> {
    let directory = scratch("selinux")?;
    let confined = directory.join("py");
    let denied = directory.join("denied");
    let allowed = directory.join("allowed");
    std::fs::copy(std::fs::canonicalize(PYTHON_BINARY)?, &confined)?;
    std::fs::write(&denied, b"")?;
    std::fs::write(&allowed, b"")?;
    label("httpd_exec_t", &confined)?;
    label("shadow_t", &denied)?;
    label("httpd_sys_rw_content_t", &allowed)?;
    label("httpd_sys_rw_content_t", &directory)?;
    let mut loaded = probe()?;
    let run = run(Command::new("runcon")
        .args(["-u", "system_u", "-r", "system_r", "-t", "httpd_t", "-l", "s0"])
        .arg(&confined)
        .args(["-I", "-c", DENY_SCRIPT])
        .arg(&denied)
        .arg(&allowed))?;
    let records = file_records(&mut loaded)?;
    assert_denied_not_recorded(&records, &run, &denied, &allowed);
    Ok(())
}


fn selinux_enforcing() -> bool {
    std::fs::read_to_string(SELINUX_ENFORCE).is_ok_and(|text| text.trim() == "1")
}


#[test]
fn an_lsm_denied_open_is_not_recorded_under_apparmor_and_under_selinux() -> Result<(), Box<dyn Error>> {
    let apparmor = Path::new(APPARMOR_DIRECTORY).exists();
    let selinux = selinux_enforcing();
    if apparmor {
        apparmor_denial()?;
    }
    if selinux {
        selinux_denial()?;
    }
    if !apparmor && !selinux {
        assert!(
            std::env::var_os(NO_LSM_MARKER).is_some(),
            "skipped by name: neither AppArmor nor an enforcing SELinux is present, nothing was tested; set {NO_LSM_MARKER} to accept this run"
        );
        writeln!(std::io::stderr(), "named skip: no LSM on this kernel, {NO_LSM_MARKER} accepted the run")?;
    }
    Ok(())
}


#[test]
fn a_chroot_names_the_file_in_the_openers_root_and_the_device_and_inode_name_the_real_file() -> Result<(), Box<dyn Error>> {
    let directory = scratch("chroot")?;
    let mut loaded = probe()?;
    let run = helper("chroot", &[&directory.to_string_lossy()])?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, run.pid);
    let (device, inode) = identity(&run)?;
    assert!(
        mine.iter()
            .any(|record| record.path == "/inner" && record.inode == inode && record.device == device),
        "{mine:?}"
    );
    Ok(())
}


#[test]
fn a_bind_mount_and_an_open_tree_clone_keep_the_real_device_and_inode() -> Result<(), Box<dyn Error>> {
    let directory = scratch("bind")?;
    let source = directory.join("source");
    let bound = directory.join("bound");
    std::fs::create_dir_all(&source)?;
    std::fs::create_dir_all(&bound)?;
    assert!(Command::new("mount").arg("--bind").arg(&source).arg(&bound).status()?.success());
    let mut loaded = probe()?;
    let through_bind = helper("write", &[&bound.join("f").to_string_lossy(), &(O_WRONLY | O_CREAT).to_string()])?;
    let through_clone = helper("opentree", &[&source.to_string_lossy()])?;
    let records = file_records(&mut loaded)?;
    Command::new("umount").arg(&bound).status()?;
    let bind_identity = identity(&through_bind)?;
    let clone_identity = identity(&through_clone)?;
    let bind_records = by_pid(&records, through_bind.pid);
    let clone_records = by_pid(&records, through_clone.pid);
    assert!(
        bind_records
            .iter()
            .any(|record| (record.device, record.inode) == bind_identity && record.path == bound.join("f").to_string_lossy()),
        "{bind_records:?}"
    );
    assert!(
        clone_records.iter().any(|record| (record.device, record.inode) == clone_identity),
        "{clone_records:?}"
    );
    Ok(())
}


#[test]
fn a_process_in_a_user_namespace_reports_its_own_mount_namespace() -> Result<(), Box<dyn Error>> {
    let directory = scratch("userns")?;
    let target = directory.join("f");
    let mut loaded = probe()?;
    let mut command = Command::new("unshare");
    command.args(["-Urm", "touch"]).arg(&target);
    let run = run(&mut command)?;
    let own = helper("write", &[&directory.join("g").to_string_lossy(), &(O_WRONLY | O_CREAT).to_string()])?;
    let records = file_records(&mut loaded)?;
    let target_text = target.to_string_lossy().to_string();
    let inside: Vec<&FileRecord> = by_pid(&records, run.pid)
        .into_iter()
        .filter(|record| record.path == target_text)
        .collect();
    let outside = by_pid(&records, own.pid);
    assert_eq!(inside.len(), 1, "{inside:?}");
    assert_eq!(outside.len(), 1, "{outside:?}");
    assert!(inside
        .iter()
        .zip(outside.iter())
        .all(|(first, second)| first.mount_namespace != second.mount_namespace));
    assert_eq!(
        outside.iter().map(|record| record.mount_namespace).collect::<Vec<u32>>(),
        [mount_namespace_of_self()?]
    );
    Ok(())
}


#[test]
fn an_overlay_write_by_an_unprivileged_user_is_recorded_with_the_merged_path() -> Result<(), Box<dyn Error>> {
    let directory = scratch("overlay")?;
    let _overlay = mount_overlay(&directory)?;
    let mut loaded = probe()?;
    let merged = directory.join("merged/f").to_string_lossy().to_string();
    let uid_text = UNPRIVILEGED_ID.to_string();
    let run = run(Command::new("setpriv")
        .args(["--reuid", &uid_text, "--regid", &uid_text, "--clear-groups", "python3", "-I", "-c"])
        .arg(HELPER)
        .args(["write", &merged, "1"]))?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, run.pid);
    assert!(
        mine.iter().any(|record| record.path == merged && record.uid == UNPRIVILEGED_ID),
        "{mine:?}"
    );
    let summary: Vec<(String, u32)> = records
        .iter()
        .filter(|record| record.path.contains("t919b-live/overlay"))
        .map(|record| (record.path.clone(), record.uid))
        .collect();
    assert!(summary.iter().all(|(_, uid)| *uid == 0 || *uid == UNPRIVILEGED_ID), "{summary:?}");
    Ok(())
}


#[test]
fn a_write_on_an_overlay_gives_a_record_of_the_user_then_one_of_uid_0_with_the_noaccount_bit() -> Result<(), Box<dyn Error>> {
    let directory = scratch("overlay-pair")?;
    let overlay = mount_overlay(&directory)?;
    open_many_as_a_user(1, &overlay.merged)?;
    let mut loaded = probe()?;
    let pid = open_many_as_a_user(1, &overlay.merged)?;
    let records = file_records(&mut loaded)?;
    let mine = by_pid(&records, pid);
    let release = kernel_release()?;
    mine.iter().try_for_each(|record| {
        writeln!(
            std::io::stdout(),
            "premise {}: uid {} mode {:#x} path {}",
            release,
            record.uid,
            record.mode,
            record.path
        )
    })?;
    let pair: Vec<(u32, bool)> = mine.iter().map(|record| (record.uid, record.mode & FMODE_NOACCOUNT != 0)).collect();
    assert_eq!(pair, [(UNPRIVILEGED_ID, false), (0, true)]);
    Ok(())
}


/// An overlay mounted by root, unmounted when dropped.
struct Overlay {
    merged: PathBuf,
}


impl Drop for Overlay {
    fn drop(&mut self) {
        let done = Command::new("umount").arg(&self.merged).status();
        assert!(done.is_ok_and(|status| status.success()) || std::thread::panicking());
    }
}


fn mount_overlay(directory: &Path) -> Result<Overlay, Box<dyn Error>> {
    ["lower", "upper", "work", "merged"]
        .iter()
        .try_for_each(|name| std::fs::create_dir_all(directory.join(name)))?;
    std::fs::write(directory.join("lower/f"), b"data")?;
    Command::new("chmod").arg("-R").arg("a+rwX").arg(directory).status()?;
    let options = format!("lowerdir={0}/lower,upperdir={0}/upper,workdir={0}/work", directory.to_string_lossy());
    let merged = directory.join("merged");
    assert!(Command::new("mount")
        .args(["-t", "overlay", "overlay", "-o"])
        .arg(&options)
        .arg(&merged)
        .status()?
        .success());
    Ok(Overlay { merged })
}


fn is_second_record(record: &FileRecord) -> bool {
    record.uid == 0 && record.mode & FMODE_NOACCOUNT != 0
}


#[test]
fn a_write_storm_leaves_a_kernel_drop_count_and_exec_records_keep_flowing() -> Result<(), Box<dyn Error>> {
    let target = scratch("storm")?.join("f");
    let mut loaded = probe()?;
    open_many(STORM_OPENS, &target)?;
    let child = Command::new(TRUE_BINARY)
        .spawn()
        .and_then(|mut process| process.wait().map(|_| process.id()))?;
    let exec = drain_exec(&mut loaded, MAX_DRAIN_PER_POLL);
    assert!(exec.records.iter().any(|record| record.pid == child), "no exec record for {child}");
    let (_, report) = file_drain(&mut loaded)?;
    assert!(matches!(report.kernel_dropped, KernelDropped::Counted(count) if count > 0), "{report:?}");
    Ok(())
}


fn open_many(opens: usize, target: &Path) -> Result<u32, Box<dyn Error>> {
    open_many_with(Command::new("python3"), opens, target)
}


fn open_many_with(mut command: Command, opens: usize, target: &Path) -> Result<u32, Box<dyn Error>> {
    command.args(["-I", "-c", OPEN_LOOP]).arg(opens.to_string()).arg(target);
    let done = run(&mut command)?;
    assert_eq!(done.code, Some(0));
    Ok(done.pid)
}


/// The same loop by an unprivileged user, in a directory of his own.
fn open_many_as_a_user(opens: usize, directory: &Path) -> Result<u32, Box<dyn Error>> {
    let mine = directory.join("user");
    std::fs::create_dir_all(&mine)?;
    std::os::unix::fs::chown(&mine, Some(UNPRIVILEGED_ID), Some(UNPRIVILEGED_ID))?;
    let mut command = Command::new("python3");
    command.uid(UNPRIVILEGED_ID).gid(UNPRIVILEGED_ID);
    open_many_with(command, opens, &mine.join("f"))
}


fn dropped(report: &DrainReport) -> Result<usize, Box<dyn Error>> {
    match report.kernel_dropped {
        KernelDropped::Counted(count) => Ok(usize::try_from(count)?),
        KernelDropped::Unknown | KernelDropped::CounterWentDown => Err(format!("{report:?}").into()),
    }
}


fn file_drain(loaded: &mut Probe) -> Result<(Vec<FileRecord>, DrainReport), Box<dyn Error>> {
    let found = drain_probes(loaded, MAX_DRAIN_PER_POLL)
        .into_iter()
        .find_map(|entry| match entry.drained {
            ProbeDrained::File(drained) => Some((drained.records, drained.report)),
            ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
        });
    Ok(found.ok_or("no file drain")?)
}


#[test]
fn more_files_than_the_exec_cap_between_two_polls_all_come_in_one_drain() -> Result<(), Box<dyn Error>> {
    let target = scratch("burst")?.join("f");
    let mut loaded = probe()?;
    let pid = open_many(BURST_OPENS, &target)?;
    let (records, report) = file_drain(&mut loaded)?;
    assert_eq!(by_pid(&records, pid).len(), BURST_OPENS, "{report:?}");
    assert_eq!(
        (report.kernel_dropped, report.limited, report.more_pending),
        (KernelDropped::Counted(0), 0, false)
    );
    Ok(())
}


#[test]
fn an_unread_file_ring_holds_its_entries_and_every_other_open_is_counted() -> Result<(), Box<dyn Error>> {
    let target = scratch("full")?.join("f");
    let mut loaded = probe()?;
    open_many(STORM_OPENS, &target)?;
    let (records, report) = file_drain(&mut loaded)?;
    let entries = FILE_RING_BYTES / FILE_RING_ENTRY_BYTES;
    assert!(
        (entries..=entries + FOREIGN_OPENS).contains(&records.len()),
        "{} kept: {report:?}",
        records.len()
    );
    assert_told(records.len(), dropped(&report)?, STORM_OPENS)
}


fn assert_told(kept: usize, lost: usize, opened: usize) -> Result<(), Box<dyn Error>> {
    writeln!(std::io::stdout(), "kept {kept} dropped {lost} opened {opened}")?;
    let told = kept + lost;
    assert!((opened..=opened + FOREIGN_OPENS).contains(&told), "{told} told for {opened} opened");
    Ok(())
}


#[test]
fn a_user_who_fills_an_unread_file_ring_leaves_room_for_every_open_of_root() -> Result<(), Box<dyn Error>> {
    let directory = scratch("root-room")?;
    let names: Vec<PathBuf> = (0..ROOT_OPENS).map(|index| directory.join(format!("root-{index}"))).collect();
    let mut loaded = probe()?;
    open_many_as_a_user(STORM_OPENS, &directory)?;
    names.iter().try_for_each(|name| std::fs::write(name, b"x"))?;
    let (records, report) = file_drain(&mut loaded)?;
    let kept = names
        .iter()
        .filter(|name| records.iter().any(|record| Path::new(&record.path) == name.as_path() && record.uid == 0))
        .count();
    writeln!(std::io::stdout(), "root: {kept} of {ROOT_OPENS} kept, {} dropped", dropped(&report)?)?;
    assert!(dropped(&report)? > 0, "{report:?}");
    assert_eq!(kept, ROOT_OPENS);
    Ok(())
}


#[test]
fn a_user_gets_three_quarters_of_the_file_ring_and_the_rest_of_his_opens_are_counted_once() -> Result<(), Box<dyn Error>> {
    let directory = scratch("user-part")?;
    let mut loaded = probe()?;
    let pid = open_many_as_a_user(STORM_OPENS, &directory)?;
    let (records, report) = file_drain(&mut loaded)?;
    let kept = by_pid(&records, pid).len();
    assert!(
        kept <= USER_PART_RECORDS && records.len() >= USER_PART_RECORDS,
        "{kept} kept, {} in the ring",
        records.len()
    );
    assert_told(kept, dropped(&report)?, STORM_OPENS)
}


#[test]
fn a_user_below_his_part_of_the_file_ring_loses_nothing() -> Result<(), Box<dyn Error>> {
    let directory = scratch("user-few")?;
    let mut loaded = probe()?;
    let pid = open_many_as_a_user(BURST_OPENS, &directory)?;
    let (records, report) = file_drain(&mut loaded)?;
    assert_eq!((by_pid(&records, pid).len(), dropped(&report)?), (BURST_OPENS, 0));
    Ok(())
}


#[test]
fn opens_refused_by_the_part_of_root_and_by_a_full_ring_are_each_counted_once() -> Result<(), Box<dyn Error>> {
    let directory = scratch("both-refuse")?;
    let mut loaded = probe()?;
    open_many_as_a_user(STORM_OPENS, &directory)?;
    open_many(ROOT_STORM_OPENS, &directory.join("root"))?;
    open_many_as_a_user(BURST_OPENS, &directory)?;
    let (records, report) = file_drain(&mut loaded)?;
    assert!(records.len() >= FILE_RING_BYTES / FILE_RING_ENTRY_BYTES, "{} in the ring", records.len());
    assert_told(records.len(), dropped(&report)?, STORM_OPENS + ROOT_STORM_OPENS + BURST_OPENS)
}


#[test]
fn the_second_records_of_an_overlay_leave_room_for_every_open_of_root() -> Result<(), Box<dyn Error>> {
    let directory = scratch("overlay-room")?;
    let names: Vec<PathBuf> = (0..ROOT_OPENS).map(|index| directory.join(format!("root-{index}"))).collect();
    let overlay = mount_overlay(&directory)?;
    let mut loaded = probe()?;
    let pid = open_many_as_a_user(STORM_OPENS, &overlay.merged)?;
    names.iter().try_for_each(|name| std::fs::write(name, b"x"))?;
    let (records, report) = file_drain(&mut loaded)?;
    let second = by_pid(&records, pid).into_iter().filter(|record| is_second_record(record)).count();
    let kept = names
        .iter()
        .filter(|name| records.iter().any(|record| Path::new(&record.path) == name.as_path() && record.uid == 0))
        .count();
    writeln!(std::io::stdout(), "root: {kept} of {ROOT_OPENS} kept, {second} second records kept")?;
    assert!(second > 0, "{report:?}");
    assert_eq!(kept, ROOT_OPENS);
    assert_told(records.len(), dropped(&report)?, STORM_OPENS * OVERLAY_RECORDS + ROOT_OPENS)
}


#[test]
fn overlay_opens_refused_by_the_part_of_root_and_by_a_full_ring_are_each_counted_once() -> Result<(), Box<dyn Error>> {
    let directory = scratch("overlay-both")?;
    let overlay = mount_overlay(&directory)?;
    let mut loaded = probe()?;
    open_many_as_a_user(STORM_OPENS, &overlay.merged)?;
    open_many(ROOT_STORM_OPENS, &directory.join("root"))?;
    open_many_as_a_user(BURST_OPENS, &overlay.merged)?;
    let (records, report) = file_drain(&mut loaded)?;
    assert!(records.len() >= FILE_RING_BYTES / FILE_RING_ENTRY_BYTES, "{} in the ring", records.len());
    let opened = (STORM_OPENS + BURST_OPENS) * OVERLAY_RECORDS + ROOT_STORM_OPENS;
    assert_told(records.len(), dropped(&report)?, opened)
}


const CONTENDERS: &str = "8";


const CONTENDER_OPENS: &str = "20000";


const CONTENTION_POLLS: u32 = 2400;


const CONTENTION_WAIT_MILLIS: u64 = 50;


const CONTENTION_SCRIPT: &str = "import os,sys,threading\n\
def work(i):\n for _ in range(int(sys.argv[3])): os.close(os.open(sys.argv[1]+'/f'+str(i), 0o101))\n\
ts=[threading.Thread(target=work,args=(i,)) for i in range(int(sys.argv[2]))]\n\
[t.start() for t in ts]\n[t.join() for t in ts]";


fn file_recursion(loaded: &mut Probe) -> Option<RecursionMisses> {
    drain_probes(loaded, MAX_DRAIN_PER_POLL)
        .into_iter()
        .find_map(|entry| match entry.drained {
            ProbeDrained::File(drained) => Some(drained.report.recursion_misses),
            ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
        })
}


fn bpftool_misses(id: u32) -> Result<Option<u64>, Box<dyn Error>> {
    let shown = Command::new("bpftool")
        .args(["prog", "show", "id", &id.to_string()])
        .output()
        .map(Some)
        .or_else(|error| (error.kind() == std::io::ErrorKind::NotFound).then_some(None).ok_or(error))?;
    let text = shown.map_or_else(
        || "bpftool is not installed: the second fdinfo read stands in for it".to_string(),
        |output| String::from_utf8_lossy(&output.stdout).to_string(),
    );
    writeln!(std::io::stdout(), "bpftool prog show id {id}: {text}")?;
    let mut words = text.split_whitespace().skip_while(|word| *word != "recursion_misses");
    words.next();
    Ok(words.next().map(str::parse::<u64>).transpose()?)
}


struct Contenders(std::process::Child);


impl Drop for Contenders {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!("contenders already gone: {error}");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!("contenders not reaped: {error}");
        }
    }
}


fn file_handle(loaded: &Probe) -> Result<&ebpf_probes::loader::ProgramHandle, Box<dyn Error>> {
    let state = loaded.states.iter().find(|state| state.spec.name == FILE_PROBE.name);
    Ok(state.and_then(|found| found.handle.as_ref()).ok_or("no program handle")?)
}


fn fdinfo_counter(loaded: &Probe) -> Result<Option<u64>, Box<dyn Error>> {
    let handle = file_handle(loaded)?;
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", handle.fd.as_raw_fd()))?;
    writeln!(std::io::stdout(), "fdinfo of program {}:\n{text}", handle.id)?;
    let line = text.lines().find_map(|line| line.strip_prefix("recursion_misses:"));
    Ok(line.map(|value| value.trim().parse::<u64>()).transpose()?)
}


#[test]
fn the_reported_recursion_misses_equal_the_kernel_counter_under_pinned_contention() -> Result<(), Box<dyn Error>> {
    let directory = scratch("recursion")?;
    let mut loaded = probe()?;
    let id = file_handle(&loaded)?.id;
    let supported = fdinfo_counter(&loaded)?.is_some();
    let mut child = Contenders(
        Command::new("taskset")
            .args(["-c", "0", "python3", "-I", "-c", CONTENTION_SCRIPT])
            .arg(&directory)
            .args([CONTENDERS, CONTENDER_OPENS])
            .spawn()?,
    );
    let mut reports = Vec::new();
    let finished = (0..CONTENTION_POLLS).find_map(|_| {
        reports.push(file_recursion(&mut loaded));
        std::thread::sleep(std::time::Duration::from_millis(CONTENTION_WAIT_MILLIS));
        child.0.try_wait().ok().flatten()
    });
    reports.push(file_recursion(&mut loaded));
    let status = finished.ok_or("the contenders did not finish")?;
    assert!(status.success(), "{status:?}");
    let counted: u64 = reports
        .iter()
        .map(|report| match report {
            Some(RecursionMisses::Counted(count)) => *count,
            _ => 0,
        })
        .sum();
    let after = fdinfo_counter(&loaded)?;
    let kernel = bpftool_misses(id)?.or(after);
    writeln!(
        std::io::stdout(),
        "supported by fdinfo: {supported}, reported recursion misses {counted}, bpftool or fdinfo {kernel:?}, reports {} of which Unsupported {}",
        reports.len(),
        reports.iter().filter(|report| **report == Some(RecursionMisses::Unsupported)).count()
    )?;
    if supported {
        assert!(
            reports.iter().all(|report| matches!(report, Some(RecursionMisses::Counted(_)))),
            "{reports:?}"
        );
        assert_eq!(counted, kernel.unwrap_or(0), "reported {counted}, kernel {kernel:?}");
    } else {
        assert!(reports.iter().all(|report| *report == Some(RecursionMisses::Unsupported)), "{reports:?}");
        assert_eq!(after, None);
    }
    Ok(())
}


#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("capture poisoned")).map(|mut held| {
            held.extend_from_slice(bytes);
            bytes.len()
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


static ANCHOR: std::sync::LazyLock<tracing::Dispatch> =
    std::sync::LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


const PROBES_LOADED: usize = PROBE_TABLE.len();


const LOSSLESS_POLLS: u32 = 240;


const LOSSLESS_WAIT_MILLIS: u64 = 250;


#[test]
fn a_lossless_run_logs_no_drain_warning_and_a_missing_counter_is_named_once_at_load() -> Result<(), Box<dyn Error>> {
    std::sync::LazyLock::force(&ANCHOR);
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let sink = captured.clone();
            move || sink.clone()
        })
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let (supported, load_lines, drain_lines) = tracing::subscriber::with_default(subscriber, || -> Result<_, Box<dyn Error>> {
        let mut loaded = probe()?;
        let supported = fdinfo_counter(&loaded)?.is_some();
        let at_load = String::from_utf8_lossy(&captured.0.lock().map_err(|_| "poisoned")?).to_string();
        (0..LOSSLESS_POLLS).try_for_each(|_| -> Result<(), Box<dyn Error>> {
            drain_probes(&mut loaded, MAX_DRAIN_PER_POLL);
            std::thread::sleep(std::time::Duration::from_millis(LOSSLESS_WAIT_MILLIS));
            Ok(())
        })?;
        let all = String::from_utf8_lossy(&captured.0.lock().map_err(|_| "poisoned")?).to_string();
        let load_lines = at_load.lines().filter(|line| line.contains("not reported by this kernel")).count();
        let drain_lines = all
            .lines()
            .filter(|line| line.contains("drain lost events") || line.contains("unreadable"))
            .count();
        Ok((supported, load_lines, drain_lines))
    })?;
    writeln!(
        std::io::stdout(),
        "supported {supported}: load lines {load_lines}, drain warn lines in {LOSSLESS_POLLS} polls {drain_lines}"
    )?;
    assert_eq!(load_lines, if supported { 0 } else { PROBES_LOADED });
    assert_eq!(drain_lines, 0);
    Ok(())
}
