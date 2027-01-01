#![cfg(feature = "ebpf-live-test")]

use ebpf_probes::drain::{KernelDropped, MAX_DRAIN_PER_POLL};
use ebpf_probes::loader::{attach_probes, drain_probes, prepare_exec_probe_from_bytes, Probe, ProbeDrained};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::record::FileRecord;
use ebpf_probes::shape::FILE_PROBE;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;


const OWN_OPENS: u64 = 200;


const THREAD_OPENS: u64 = 100;


const CHILD_RUNS: usize = 20;


const FLOOD_OPENS: u64 = 3000;


const SAME_COMM_RUNS: u64 = 200;


const SCRATCH: &str = "/tmp/t919j-live";


struct FileDrain {
    records: Vec<FileRecord>,
    kernel_dropped: KernelDropped,
    own_skipped: Option<KernelDropped>,
}


fn probe_for(own_tgid: u32) -> Result<Probe, Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut loaded = prepare_exec_probe_from_bytes(&bytes, own_tgid)?;
    attach_probes(&mut loaded)?;
    assert!(loaded.unavailable.is_empty(), "{:?}", loaded.unavailable);
    Ok(loaded)
}


fn file_drain(loaded: &mut Probe) -> Result<FileDrain, Box<dyn Error>> {
    let drains = drain_probes(loaded, MAX_DRAIN_PER_POLL);
    let found = drains.into_iter().find(|entry| entry.name == FILE_PROBE.name).ok_or("no file drain")?;
    let own_skipped = found.own_skipped;
    match found.drained {
        ProbeDrained::File(drained) => Ok(FileDrain {
            records: drained.records,
            kernel_dropped: drained.report.kernel_dropped,
            own_skipped,
        }),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => Err("the file entry holds another probe drain".into()),
    }
}


fn scratch(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let directory = Path::new(SCRATCH).join(name);
    if directory.exists() {
        std::fs::remove_dir_all(&directory)?;
    }
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}


fn write_files(directory: &Path, count: u64, prefix: &str) -> Result<(), Box<dyn Error>> {
    (0..count).try_for_each(|index| std::fs::write(directory.join(format!("{prefix}{index}")), b"x"))?;
    Ok(())
}


fn skipped_count(drain: &FileDrain) -> Result<u64, Box<dyn Error>> {
    match drain.own_skipped {
        Some(KernelDropped::Counted(count)) => Ok(count),
        other => Err(format!("own skip count is {other:?}").into()),
    }
}


fn by_pid(records: &[FileRecord], pid: u32) -> Vec<&FileRecord> {
    records.iter().filter(|record| record.pid == pid).collect()
}


#[test]
fn own_opens_of_every_thread_are_skipped_in_the_kernel_counted_and_never_reach_the_ring() -> Result<(), Box<dyn Error>> {
    let directory = scratch("own")?;
    let mut loaded = probe_for(std::process::id())?;
    write_files(&directory, OWN_OPENS, "main")?;
    let threaded = directory.clone();
    std::thread::spawn(move || write_files(&threaded, THREAD_OPENS, "thread").map_err(|error| error.to_string()))
        .join()
        .map_err(|_| "the writer thread panicked")??;
    let drain = file_drain(&mut loaded)?;
    assert!(
        by_pid(&drain.records, std::process::id()).is_empty(),
        "own records reached the ring: {:?}",
        drain.records
    );
    assert!(skipped_count(&drain)? >= OWN_OPENS + THREAD_OPENS, "{:?}", drain.own_skipped);
    Ok(())
}


#[test]
fn children_of_the_filtered_process_get_their_own_tgid_and_stay_recorded() -> Result<(), Box<dyn Error>> {
    let directory = scratch("children")?;
    let mut loaded = probe_for(std::process::id())?;
    let pids = (0..CHILD_RUNS)
        .map(|index| -> Result<u32, Box<dyn Error>> {
            let mut child = Command::new("touch").arg(directory.join(format!("child{index}"))).spawn()?;
            let pid = child.id();
            child.wait()?;
            Ok(pid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let drain = file_drain(&mut loaded)?;
    let missing: Vec<&u32> = pids.iter().filter(|pid| by_pid(&drain.records, **pid).is_empty()).collect();
    assert!(missing.is_empty(), "children not recorded: {missing:?}");
    Ok(())
}


#[test]
fn a_tgid_of_zero_filters_nothing_and_counts_no_skip() -> Result<(), Box<dyn Error>> {
    let directory = scratch("zero")?;
    let mut loaded = probe_for(0)?;
    write_files(&directory, OWN_OPENS, "main")?;
    let drain = file_drain(&mut loaded)?;
    assert!(
        by_pid(&drain.records, std::process::id()).len() >= usize::try_from(OWN_OPENS)?,
        "{}",
        drain.records.len()
    );
    assert_eq!(drain.own_skipped, Some(KernelDropped::Counted(0)));
    Ok(())
}


#[test]
fn another_tgid_than_the_openers_is_never_skipped() -> Result<(), Box<dyn Error>> {
    let directory = scratch("other")?;
    let mut loaded = probe_for(std::process::id().wrapping_add(1))?;
    write_files(&directory, OWN_OPENS, "main")?;
    let drain = file_drain(&mut loaded)?;
    assert!(by_pid(&drain.records, std::process::id()).len() >= usize::try_from(OWN_OPENS)?);
    assert_eq!(drain.own_skipped, Some(KernelDropped::Counted(0)));
    Ok(())
}


#[test]
fn a_flood_of_own_opens_takes_no_ring_space_and_causes_no_kernel_drop() -> Result<(), Box<dyn Error>> {
    let directory = scratch("flood")?;
    let mut loaded = probe_for(std::process::id())?;
    write_files(&directory, FLOOD_OPENS, "flood")?;
    let drain = file_drain(&mut loaded)?;
    assert_eq!(drain.kernel_dropped, KernelDropped::Counted(0));
    assert!(drain.records.is_empty(), "{}", drain.records.len());
    assert!(skipped_count(&drain)? >= FLOOD_OPENS);
    Ok(())
}


#[test]
fn a_copy_of_a_tool_named_like_this_process_is_recorded_because_only_the_tgid_decides() -> Result<(), Box<dyn Error>> {
    let directory = scratch("samecomm")?;
    let own_comm = std::fs::read_to_string("/proc/self/comm")?;
    let copy = directory.join(own_comm.trim());
    let installed = Command::new("install").args(["-m", "755", "/bin/sh"]).arg(&copy).status()?;
    assert!(installed.success());
    let mut loaded = probe_for(std::process::id())?;
    let pids = (0..SAME_COMM_RUNS)
        .map(|index| -> Result<u32, Box<dyn Error>> {
            let mut child = Command::new(&copy)
                .args(["-c", ": > \"$0\""])
                .arg(directory.join(format!("same{index}")))
                .spawn()?;
            let pid = child.id();
            child.wait()?;
            Ok(pid)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let drain = file_drain(&mut loaded)?;
    let seen = pids.iter().filter(|pid| !by_pid(&drain.records, **pid).is_empty()).count();
    assert_eq!(seen, pids.len(), "recorded {seen} of {}", pids.len());
    Ok(())
}
