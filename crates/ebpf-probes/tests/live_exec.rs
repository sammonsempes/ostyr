#![cfg(feature = "ebpf-live-test")]

use aya::programs::loaded_programs;
use ebpf_probes::btf::Unsupported;
use ebpf_probes::drain::{KernelDropped, MAX_DRAIN_PER_POLL};
use ebpf_probes::error::LoadError;
use ebpf_probes::loader::{
    attach_exec_probe, drain_exec, drain_probes, load_exec_probe, load_exec_probe_from_bytes, prepare_probes_from_bytes, prepare_probes_with,
    read_dropped, run_exec_probe, Probe, ProbeDrained,
};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::record::{decode_exec, escape_comm, ExecRecord, FilenameStatus};
use ebpf_probes::shape::{ProbeSpec, RecordKind, ShapeError, CGROUP_PROBE, EXEC_PROBE, FILE_PROBE, PROGRAM_NAME};
use std::error::Error;
use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;


const UNPRIVILEGED_UID: u32 = 65534;


const TRUE_BINARY: &str = "/usr/bin/true";


const STORM_EXECS: u32 = 3000;


const HALVES: usize = 2;


const MARKER: &str = "MARKER-7f3a9c";


const UNLOAD_POLL_ATTEMPTS: u32 = 200;


const UNLOAD_POLL_MILLIS: u64 = 50;


fn load() -> Result<Probe, Box<dyn Error>> {
    Ok(load_exec_probe(Path::new(EXEC_OBJECT_PATH))?)
}


fn run_true_as_nobody() -> Result<u32, Box<dyn Error>> {
    let mut process = Command::new("setpriv")
        .arg("--reuid")
        .arg(UNPRIVILEGED_UID.to_string())
        .arg(TRUE_BINARY)
        .spawn()?;
    let child = process.id();
    process.wait()?;
    Ok(child)
}


fn program_ids() -> Result<Vec<u32>, Box<dyn Error>> {
    let infos = loaded_programs().collect::<Result<Vec<_>, _>>()?;
    Ok(infos.iter().map(|info| info.id()).collect())
}


fn wait_until_unloaded(held: u32) -> Result<bool, Box<dyn Error>> {
    let gone = (0..UNLOAD_POLL_ATTEMPTS).find_map(|_| match program_ids() {
        Ok(ids) if !ids.contains(&held) => Some(Ok(())),
        Ok(_) => {
            std::thread::sleep(Duration::from_millis(UNLOAD_POLL_MILLIS));
            None
        }
        Err(error) => Some(Err(error)),
    });
    Ok(gone.transpose()?.is_some())
}


fn assert_no_marker(error: &LoadError) {
    let first: &(dyn std::error::Error + 'static) = error;
    let chain = std::iter::successors(Some(first), |inner| (*inner).source());
    let texts: Vec<String> = chain.flat_map(|inner| [inner.to_string(), format!("{inner:?}")]).collect();
    assert!(texts.iter().all(|text| !text.contains(MARKER)), "{texts:?}");
}


#[test]
fn an_unprivileged_exec_is_drained_with_pid_ppid_uid_and_comm() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    let child = run_true_as_nobody()?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    let record = drained
        .records
        .iter()
        .find(|record| record.pid == child && record.comm == "true")
        .ok_or_else(|| format!("no exec record for pid {child} among {}", drained.records.len()))?;
    assert_eq!(record.ppid, std::process::id());
    assert_eq!(record.uid, UNPRIVILEGED_UID);
    assert_eq!(drained.report.refused, 0);
    assert_eq!(drained.report.kernel_dropped, KernelDropped::Counted(0));
    Ok(())
}


#[test]
fn an_undrained_storm_is_a_loud_kernel_drop_count() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    (0..STORM_EXECS).try_for_each(|_| Command::new(TRUE_BINARY).status().map(drop))?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    writeln!(std::io::stdout(), "storm: {:?}", drained.report)?;
    assert!(
        matches!(drained.report.kernel_dropped, KernelDropped::Counted(count) if count > 0),
        "{:?}",
        drained.report
    );
    Ok(())
}


#[test]
fn dropping_the_probe_unloads_the_program() -> Result<(), Box<dyn Error>> {
    let probe = load()?;
    let held = probe.ebpf.program(PROGRAM_NAME).ok_or("program is missing")?.info()?.id();
    assert!(program_ids()?.contains(&held));
    drop(probe);
    assert!(wait_until_unloaded(held)?, "program {held} is still loaded after the drop");
    Ok(())
}


#[test]
fn a_forged_object_fails_by_name_and_keeps_no_aya_text() -> Result<(), Box<dyn Error>> {
    let forged = format!("{MARKER} this is not an ELF object").into_bytes();
    let refused = load_exec_probe_from_bytes(&forged).err().ok_or("a forged object loaded")?;
    assert_no_marker(&refused);
    assert_eq!(refused, LoadError::Shape(ShapeError::Parse));
    let mut truncated = read_object(Path::new(EXEC_OBJECT_PATH))?;
    truncated.truncate(truncated.len() / HALVES);
    let cut = load_exec_probe_from_bytes(&truncated).err().ok_or("a truncated object loaded")?;
    assert_no_marker(&cut);
    Ok(())
}


#[test]
fn a_stop_set_before_the_attach_attaches_nothing_and_leaves_no_program() -> Result<(), Box<dyn Error>> {
    let before = program_ids()?;
    let stop = AtomicBool::new(true);
    let attached = AtomicBool::new(false);
    let polls = run_exec_probe(
        &stop,
        1,
        0,
        &mut || None,
        &mut |_, _| attached.store(true, Ordering::Relaxed),
        &mut |_| (),
    )?;
    assert_eq!(polls, 0);
    assert!(!attached.load(Ordering::Relaxed), "the probe attached after the stop flag was set");
    let fresh: Vec<u32> = program_ids()?.into_iter().filter(|id| !before.contains(id)).collect();
    let gone = fresh.iter().map(|id| wait_until_unloaded(*id)).collect::<Result<Vec<_>, _>>()?;
    assert!(
        gone.iter().all(|unloaded| *unloaded),
        "a program loaded by the stopped run is still listed: {fresh:?}"
    );
    Ok(())
}


const GHOST_PROGRAM: &str = "ghost_program";


#[test]
fn a_table_naming_a_missing_section_fails_whole_and_named_and_loads_nothing() -> Result<(), Box<dyn Error>> {
    let before = program_ids()?;
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let ghost = ProbeSpec {
        program: GHOST_PROGRAM,
        ..EXEC_PROBE
    };
    let refused = prepare_probes_from_bytes(&bytes, &[EXEC_PROBE, FILE_PROBE, CGROUP_PROBE, ghost], 0)
        .err()
        .ok_or("a missing section loaded")?;
    assert_eq!(refused, LoadError::Shape(ShapeError::MissingProgram(GHOST_PROGRAM)));
    assert!(refused.to_string().contains(GHOST_PROGRAM) || refused.source().is_some_and(|cause| cause.to_string().contains(GHOST_PROGRAM)));
    let fresh: Vec<u32> = program_ids()?.into_iter().filter(|id| !before.contains(id)).collect();
    assert!(fresh.is_empty(), "programs left loaded: {fresh:?}");
    Ok(())
}


#[test]
fn the_shared_drain_reports_each_probe_by_name() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    let child = run_true_as_nobody()?;
    let drains = drain_probes(&mut probe, MAX_DRAIN_PER_POLL);
    let names: Vec<&str> = drains.iter().map(|entry| entry.name).collect();
    assert_eq!(
        names,
        [EXEC_PROBE.name, FILE_PROBE.name, CGROUP_PROBE.name],
        "unavailable probes: {:?}",
        probe.unavailable
    );
    let found = drains
        .iter()
        .any(|entry| matches!(&entry.drained, ProbeDrained::Exec(drained) if drained.records.iter().any(|record| record.pid == child)));
    assert!(found, "no record for pid {child}");
    Ok(())
}


const REFUSED_FILE_PROBE: &str = "file_refused";


#[test]
fn a_refused_file_program_leaves_exec_running_and_is_named() -> Result<(), Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let refused = ProbeSpec {
        name: REFUSED_FILE_PROBE,
        ..FILE_PROBE
    };
    let mut probe = prepare_probes_from_bytes(&bytes, &[EXEC_PROBE, FILE_PROBE, CGROUP_PROBE, refused], 0)?;
    assert_eq!(probe.unavailable.len(), 1, "unavailable probes: {:?}", probe.unavailable);
    let lost = probe.unavailable.first().ok_or("no unavailable probe")?;
    assert_eq!(lost.probe, REFUSED_FILE_PROBE);
    assert!(lost.to_string().contains(REFUSED_FILE_PROBE), "{lost}");
    assert!(matches!(lost.reason, LoadError::ProgramLoad { probe: named, .. } if named == REFUSED_FILE_PROBE));
    ebpf_probes::loader::attach_exec_probe(&mut probe)?;
    let child = run_true_as_nobody()?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    assert!(drained.records.iter().any(|record| record.pid == child), "no exec record for pid {child}");
    Ok(())
}


const NAME_LIMIT: usize = 255;


const NAME_LIMIT_WITH_NUL: usize = 256;


const RING_RECORDS: usize = 1638;


const RACE_ATTEMPTS: u32 = 400;


const FLOOD_EXECS: u32 = 200;


const DOT_PAIRS: usize = 1998;


const PAIR_BYTES: usize = 2;


const HIGH_BYTE: u8 = 0xff;


const LENGTH_OF_255: u32 = 256;


const LENGTH_OF_256: u32 = 257;


const LENGTH_OF_257: u32 = 258;


const DIRECTORY_MODE: u32 = 0o755;


const SCRIPT_BODY: &str = "#!/bin/sh\necho \"$0\"\n";


const FEXECVE_SCRIPT: &str = "import os, signal\nsignal.alarm(120)\nfd = os.open('/usr/bin/true', os.O_RDONLY)\nos.execve(fd, ['true'], {})\n";


const MEMFD_SCRIPT: &str =
    "import ctypes, os, signal\nsignal.alarm(120)\nfd = ctypes.CDLL(None).syscall(319, b't1062', 0)\nos.write(fd, open('/usr/bin/true', 'rb').read())\nos.execve(fd, ['true'], {})\n";


const DIRFD_SCRIPT: &str = "import ctypes, os, signal, sys\nsignal.alarm(120)\nlibc = ctypes.CDLL(None, use_errno=True)\nd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)\nargv = (ctypes.c_char_p * 2)(b'x', None)\nenvp = (ctypes.c_char_p * 1)(None)\nlibc.syscall(322, d, sys.argv[2].encode(), argv, envp, 0)\nos._exit(97)\n";


const THREAD_SCRIPT: &str =
    "import os, signal, sys, threading\nsignal.alarm(120)\nt = threading.Thread(target=lambda: os.execv(sys.argv[1], ['x']))\nt.start()\nt.join()\n";


const RACE_SCRIPT: &str = "import ctypes, os, signal, sys, threading\nsignal.alarm(120)\nlibc = ctypes.CDLL(None, use_errno=True)\nnames = [sys.argv[1].encode(), sys.argv[2].encode()]\nbuf = ctypes.create_string_buffer(names[0], len(names[0]) + 1)\nargv = (ctypes.c_char_p * 2)(b'x', None)\nenvp = (ctypes.c_char_p * 1)(None)\nstop = []\ndef flip():\n    n = 0\n    while not stop:\n        n ^= 1\n        ctypes.memmove(buf, names[n], len(names[n]) + 1)\nthreading.Thread(target=flip, daemon=True).start()\nlibc.execve(buf, argv, envp)\nstop.append(1)\nos._exit(97)\n";


fn scratch_dir(label: &str) -> Result<PathBuf, Box<dyn Error>> {
    let directory = PathBuf::from(format!("/tmp/t1062-{}-{label}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
    Ok(directory)
}


fn install_file(source: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    let status = Command::new("install").arg("-m").arg("755").arg(source).arg(destination).status()?;
    status.success().then_some(()).ok_or_else(|| format!("install failed: {status}"))?;
    Ok(())
}


fn spawn_as_nobody(program: &OsStr, directory: &Path) -> Result<u32, Box<dyn Error>> {
    let mut child = Command::new(program).current_dir(directory).uid(UNPRIVILEGED_UID).spawn()?;
    let pid = child.id();
    child.wait()?;
    Ok(pid)
}


fn record_of(records: &[ExecRecord], pid: u32) -> Result<&ExecRecord, Box<dyn Error>> {
    Ok(records
        .iter()
        .rev()
        .find(|record| record.pid == pid)
        .ok_or_else(|| format!("no exec record for pid {pid}"))?)
}


fn last_record_of(probe: &mut Probe, child: u32) -> Result<ExecRecord, Box<dyn Error>> {
    let drained = drain_exec(probe, MAX_DRAIN_PER_POLL);
    Ok(record_of(&drained.records, child)?.clone())
}


fn python_pid_record(probe: &mut Probe, script: &str, arguments: &[&OsStr]) -> Result<ExecRecord, Box<dyn Error>> {
    let mut child = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(script)
        .args(arguments)
        .uid(UNPRIVILEGED_UID)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    child.wait()?;
    last_record_of(probe, pid)
}


fn assert_complete(record: &ExecRecord, expected: &[u8]) {
    assert_eq!(record.filename_status, FilenameStatus::Complete, "{record:?}");
    assert_eq!(record.filename, escape_comm(expected), "{record:?}");
    assert_eq!(usize::try_from(record.filename_length).ok(), Some(expected.len() + 1), "{record:?}");
}


#[test]
fn a_tmp_exec_carries_its_absolute_path_and_a_relative_and_a_padded_one_carry_what_the_task_passed() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("paths")?;
    let target = directory.join("x");
    install_file(Path::new(TRUE_BINARY), &target)?;
    let mut probe = load()?;
    let absolute = spawn_as_nobody(target.as_os_str(), Path::new("/"))?;
    let relative = spawn_as_nobody(OsStr::new("./x"), &directory)?;
    let padded_text = format!("//{}/./x", directory.display().to_string().trim_start_matches('/'));
    let padded = spawn_as_nobody(OsStr::new(&padded_text), Path::new("/"))?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    assert_complete(record_of(&drained.records, absolute)?, target.as_os_str().as_bytes());
    assert_complete(record_of(&drained.records, relative)?, b"./x");
    assert_complete(record_of(&drained.records, padded)?, padded_text.as_bytes());
    assert_eq!(record_of(&drained.records, absolute)?.comm, "x");
    assert_eq!(record_of(&drained.records, absolute)?.uid, UNPRIVILEGED_UID);
    Ok(())
}


#[test]
fn names_of_255_256_and_257_bytes_are_complete_then_cut_with_the_length_kept() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("lengths")?;
    let base = directory.as_os_str().as_bytes().len() + 1;
    let [short, exact, over] = [NAME_LIMIT, NAME_LIMIT_WITH_NUL, NAME_LIMIT_WITH_NUL + 1].map(|total| directory.join("n".repeat(total - base)));
    [&short, &exact, &over]
        .iter()
        .try_for_each(|path| install_file(Path::new(TRUE_BINARY), path))?;
    let mut probe = load()?;
    let pids = [&short, &exact, &over].map(|path| spawn_as_nobody(path.as_os_str(), Path::new("/")));
    let [short_pid, exact_pid, over_pid] = pids;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    let first = record_of(&drained.records, short_pid?)?;
    let second = record_of(&drained.records, exact_pid?)?;
    let third = record_of(&drained.records, over_pid?)?;
    assert_complete(first, short.as_os_str().as_bytes());
    assert_eq!((first.filename.len(), first.filename_length), (NAME_LIMIT, LENGTH_OF_255));
    assert_eq!(
        (second.filename_status, second.filename_length, second.filename.len()),
        (FilenameStatus::Cut, LENGTH_OF_256, NAME_LIMIT)
    );
    assert_eq!(
        (third.filename_status, third.filename_length, third.filename.len()),
        (FilenameStatus::Cut, LENGTH_OF_257, NAME_LIMIT)
    );
    assert!(exact.as_os_str().as_bytes().starts_with(second.filename.as_bytes()));
    Ok(())
}


#[test]
fn hostile_bytes_in_a_name_are_escaped_and_never_forge_a_line() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("bytes")?;
    let mut raw_name = b"x\xff\x1b\n\"\\".to_vec();
    raw_name.extend_from_slice("\u{202e}".as_bytes());
    raw_name.extend_from_slice(b"{\"event\":\"ostyr.exec\"}");
    let target = directory.join(OsStr::from_bytes(&raw_name));
    install_file(Path::new(TRUE_BINARY), &target)?;
    let mut probe = load()?;
    let pid = spawn_as_nobody(target.as_os_str(), Path::new("/"))?;
    let record = last_record_of(&mut probe, pid)?;
    assert_complete(&record, target.as_os_str().as_bytes());
    assert!(
        record.filename.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' '),
        "{}",
        record.filename
    );
    assert!(record.filename.contains("\\x5c") && record.filename.contains("\\xff") && record.filename.contains("\\x1b"));
    assert!(record.filename.contains("\\x0a") && record.filename.contains("\\xe2\\x80\\xae"));
    Ok(())
}


#[test]
fn a_script_gives_the_script_and_a_symlink_gives_the_link() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("script")?;
    let source = directory.join("source.sh");
    std::fs::write(&source, SCRIPT_BODY)?;
    let script = directory.join("script.sh");
    install_file(&source, &script)?;
    let link = directory.join("link");
    std::os::unix::fs::symlink(TRUE_BINARY, &link)?;
    let mut probe = load()?;
    let script_pid = spawn_as_nobody(script.as_os_str(), Path::new("/"))?;
    let link_pid = spawn_as_nobody(link.as_os_str(), Path::new("/"))?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    assert_complete(record_of(&drained.records, script_pid)?, script.as_os_str().as_bytes());
    assert_complete(record_of(&drained.records, link_pid)?, link.as_os_str().as_bytes());
    Ok(())
}


fn is_fd_path(text: &str, suffix: &str) -> bool {
    text.strip_prefix("/dev/fd/")
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}


#[test]
fn fexecve_a_memfd_and_a_dirfd_with_a_relative_name_give_dev_fd_paths() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("fd")?;
    install_file(Path::new(TRUE_BINARY), &directory.join("x"))?;
    let mut probe = load()?;
    let fexecve = python_pid_record(&mut probe, FEXECVE_SCRIPT, &[])?;
    let memfd = python_pid_record(&mut probe, MEMFD_SCRIPT, &[])?;
    let dirfd = python_pid_record(&mut probe, DIRFD_SCRIPT, &[directory.as_os_str(), OsStr::new("x")])?;
    let long_relative = format!("{}x", "./".repeat(DOT_PAIRS));
    let long = python_pid_record(&mut probe, DIRFD_SCRIPT, &[directory.as_os_str(), OsStr::new(&long_relative)])?;
    assert!(is_fd_path(&fexecve.filename, ""), "{fexecve:?}");
    assert!(is_fd_path(&memfd.filename, ""), "{memfd:?}");
    assert!(is_fd_path(&dirfd.filename, "/x"), "{dirfd:?}");
    assert_eq!((long.filename_status, long.filename.len()), (FilenameStatus::Cut, NAME_LIMIT), "{long:?}");
    assert!(long.filename_length > u32::try_from(DOT_PAIRS * PAIR_BYTES)?, "{long:?}");
    assert!(long.filename.starts_with("/dev/fd/"));
    Ok(())
}


#[test]
fn an_exec_from_a_non_leader_thread_is_recorded_under_the_process_id_with_its_path() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("thread")?;
    let target = directory.join("x");
    install_file(Path::new(TRUE_BINARY), &target)?;
    let mut probe = load()?;
    let record = python_pid_record(&mut probe, THREAD_SCRIPT, &[target.as_os_str()])?;
    assert_complete(&record, target.as_os_str().as_bytes());
    Ok(())
}


fn race_once(probe: &mut Probe, first: &Path, second: &Path) -> Result<String, Box<dyn Error>> {
    let child = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(RACE_SCRIPT)
        .arg(first)
        .arg(second)
        .uid(UNPRIVILEGED_UID)
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    let printed = String::from_utf8(output.stdout)?.trim().to_string();
    let record = last_record_of(probe, pid)?;
    assert_eq!(record.filename, printed, "the record names a path the kernel did not run");
    Ok(printed)
}


#[test]
fn a_thread_rewriting_the_execve_path_buffer_never_changes_what_a_record_names() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("race")?;
    let source = directory.join("source.sh");
    std::fs::write(&source, SCRIPT_BODY)?;
    let first = directory.join("aaaa");
    let second = directory.join("bbbb");
    install_file(&source, &first)?;
    install_file(&source, &second)?;
    let mut probe = load()?;
    let wanted = [first.display().to_string(), second.display().to_string()];
    let seen = (0..RACE_ATTEMPTS).try_fold(Vec::<String>::new(), |mut seen, _| -> Result<Vec<String>, Box<dyn Error>> {
        if !wanted.iter().all(|name| seen.contains(name)) {
            seen.push(race_once(&mut probe, &first, &second)?);
        }
        Ok(seen)
    })?;
    assert!(
        wanted.iter().all(|name| seen.contains(name)),
        "the flipper never landed on both names in {RACE_ATTEMPTS} runs: {seen:?}"
    );
    Ok(())
}


#[test]
fn an_undrained_storm_keeps_exactly_the_ring_and_counts_every_other_exec() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    (0..STORM_EXECS).try_for_each(|_| Command::new(TRUE_BINARY).status().map(drop))?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    let report = &drained.report;
    let held = report.delivered + usize::try_from(report.limited)? + usize::try_from(report.refused)?;
    let floor = u64::from(STORM_EXECS) - u64::try_from(RING_RECORDS)?;
    assert_eq!(held, RING_RECORDS, "{report:?}");
    assert!(
        matches!(report.kernel_dropped, KernelDropped::Counted(count) if count >= floor),
        "{report:?}"
    );
    Ok(())
}


#[test]
fn a_flood_of_255_byte_names_of_high_bytes_is_all_complete_and_bounded() -> Result<(), Box<dyn Error>> {
    let directory = scratch_dir("flood")?;
    let base = directory.as_os_str().as_bytes().len() + 1;
    let target = directory.join(OsStr::from_bytes(&vec![HIGH_BYTE; NAME_LIMIT - base]));
    install_file(Path::new(TRUE_BINARY), &target)?;
    let mut probe = load()?;
    let pids = (0..FLOOD_EXECS)
        .map(|_| spawn_as_nobody(target.as_os_str(), Path::new("/")))
        .collect::<Result<Vec<u32>, _>>()?;
    let drained = drain_exec(&mut probe, MAX_DRAIN_PER_POLL);
    let ours = drained.records.iter().filter(|record| pids.contains(&record.pid)).collect::<Vec<_>>();
    let report = &drained.report;
    let dropped = match report.kernel_dropped {
        KernelDropped::Counted(count) => count,
        _ => 0,
    };
    let lost = report.limited + report.refused + dropped;
    assert!(!ours.is_empty(), "{report:?}");
    assert!(
        u64::try_from(ours.len())? + lost >= u64::from(FLOOD_EXECS),
        "{} records and {lost} counted losses of {FLOOD_EXECS} execs: {report:?}",
        ours.len()
    );
    ours.iter().for_each(|record| assert_complete(record, target.as_os_str().as_bytes()));
    Ok(())
}


fn refuse_filename(_btf: &[u8]) -> Result<u32, Unsupported> {
    Err(Unsupported("t1062 live refusal"))
}


#[test]
fn a_refused_filename_lookup_leaves_exec_running_with_the_sentinel_and_no_name() -> Result<(), Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut probe = prepare_probes_with(&bytes, &[EXEC_PROBE, FILE_PROBE, CGROUP_PROBE], 0, refuse_filename)?;
    attach_exec_probe(&mut probe)?;
    let child = run_true_as_nobody()?;
    let record = last_record_of(&mut probe, child)?;
    assert_eq!(record.filename_status, FilenameStatus::Unavailable, "{record:?}");
    assert_eq!((record.filename.as_str(), record.filename_length), ("", 0));
    assert_eq!(record.comm, "true");
    assert_eq!(record.uid, UNPRIVILEGED_UID);
    Ok(())
}


#[test]
fn the_object_records_the_executed_path_of_a_plain_true() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    let child = run_true_as_nobody()?;
    let record = last_record_of(&mut probe, child)?;
    assert_eq!(record.filename_status, FilenameStatus::Complete, "{record:?}");
    assert_eq!(record.filename, TRUE_BINARY, "{record:?}");
    Ok(())
}


const ROOT_UID: u32 = 0;


const ROOT_EXECS: u32 = 100;


const FEW_USER_EXECS: u32 = 1000;


const USER_PART_RECORDS: usize = 1229;


/// Every record in the ring before the limiter, and the kernel's drop count; each load has a ring of its own, so an agent that runs beside the test empties nothing of it.
fn whole_ring(probe: &mut Probe) -> Result<(Vec<ExecRecord>, usize), Box<dyn Error>> {
    let state = probe
        .states
        .iter_mut()
        .find(|state| state.spec.kind == RecordKind::Exec)
        .ok_or("no exec probe")?;
    let raw: Vec<Vec<u8>> = std::iter::from_fn(|| state.ring.next().map(|item| item.to_vec()))
        .take(MAX_DRAIN_PER_POLL)
        .collect();
    let records = raw.iter().map(|bytes| decode_exec(bytes)).collect::<Result<Vec<_>, _>>()?;
    Ok((records, usize::try_from(read_dropped(&state.drops)?)?))
}


fn start_as_nobody(count: u32) -> Result<(), Box<dyn Error>> {
    (0..count).try_for_each(|_| spawn_as_nobody(OsStr::new(TRUE_BINARY), Path::new("/")).map(drop))
}


fn count_of_nobody(records: &[ExecRecord]) -> usize {
    records.iter().filter(|record| record.uid == UNPRIVILEGED_UID).count()
}


#[test]
fn a_user_who_floods_an_unread_ring_leaves_room_for_every_start_of_root() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    start_as_nobody(STORM_EXECS)?;
    let started = (0..ROOT_EXECS)
        .map(|_| {
            let mut child = Command::new(TRUE_BINARY).spawn()?;
            child.wait().map(|_| child.id())
        })
        .collect::<Result<Vec<u32>, _>>()?;
    let (records, dropped) = whole_ring(&mut probe)?;
    let kept = started
        .iter()
        .filter(|pid| records.iter().any(|record| record.pid == **pid && record.uid == ROOT_UID))
        .count();
    writeln!(
        std::io::stdout(),
        "root: {kept} of {ROOT_EXECS} kept, user: {} kept, {dropped} dropped",
        count_of_nobody(&records)
    )?;
    assert_eq!(kept, started.len());
    Ok(())
}


#[test]
fn a_user_gets_three_quarters_of_the_ring_and_the_rest_of_his_starts_are_counted() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    start_as_nobody(STORM_EXECS)?;
    let (records, dropped) = whole_ring(&mut probe)?;
    let kept = count_of_nobody(&records);
    writeln!(std::io::stdout(), "user: {kept} kept, {dropped} dropped, {} in the ring", records.len())?;
    assert!(
        kept <= USER_PART_RECORDS && records.len() >= USER_PART_RECORDS,
        "{kept} kept, {} in the ring",
        records.len()
    );
    assert_eq!(kept + dropped, usize::try_from(STORM_EXECS)?);
    Ok(())
}


#[test]
fn a_user_below_his_part_of_the_ring_loses_nothing() -> Result<(), Box<dyn Error>> {
    let mut probe = load()?;
    start_as_nobody(FEW_USER_EXECS)?;
    let (records, dropped) = whole_ring(&mut probe)?;
    assert_eq!((count_of_nobody(&records), dropped), (usize::try_from(FEW_USER_EXECS)?, 0));
    Ok(())
}
