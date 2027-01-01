#![cfg(feature = "ebpf-live-test")]

use ebpf_probes::drain::MAX_DRAIN_PER_POLL;
use ebpf_probes::loader::{attach_probes, drain_probes, prepare_exec_probe_from_bytes, Probe, ProbeDrained};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::record::CgroupRecord;
use std::error::Error;
use std::os::unix::fs::{chown, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;


const CGROUP_ROOT: &str = "/sys/fs/cgroup";


const UNPRIVILEGED_ID: u32 = 65534;


const SCRATCH_PREFIX: &str = "ostyr-live-cgroup";


struct Mounted {
    directory: PathBuf,
}


impl Drop for Mounted {
    fn drop(&mut self) {
        if let Err(error) = Command::new("umount").arg(&self.directory).status() {
            tracing::warn!("umount of the scratch hierarchy failed: {error}");
        }
        if let Err(error) = std::fs::remove_dir(&self.directory) {
            tracing::warn!("removal of the scratch mount point failed: {error}");
        }
    }
}


struct Created {
    directory: PathBuf,
}


impl Drop for Created {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir(&self.directory) {
            tracing::warn!("removal of a scratch cgroup failed: {error}");
        }
    }
}


fn probe() -> Result<Probe, Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut loaded = prepare_exec_probe_from_bytes(&bytes, 0)?;
    attach_probes(&mut loaded)?;
    assert!(loaded.unavailable.is_empty(), "{:?}", loaded.unavailable);
    Ok(loaded)
}


fn cgroup_records(loaded: &mut Probe) -> Result<Vec<CgroupRecord>, Box<dyn Error>> {
    let drains = drain_probes(loaded, MAX_DRAIN_PER_POLL);
    let records = drains.into_iter().find_map(|entry| match entry.drained {
        ProbeDrained::Cgroup(drained) => Some(drained.records),
        ProbeDrained::Exec(_) | ProbeDrained::File(_) => None,
    });
    Ok(records.ok_or("no cgroup drain")?)
}


fn scratch_name(suffix: &str) -> String {
    format!("{SCRATCH_PREFIX}-{}-{suffix}", std::process::id())
}


fn named<'a>(records: &'a [CgroupRecord], name: &str) -> Vec<&'a CgroupRecord> {
    records.iter().filter(|record| record.path.contains(name)).collect()
}


#[test]
fn a_root_mkdir_in_the_default_hierarchy_gives_one_record_with_the_directory_inode() -> Result<(), Box<dyn Error>> {
    let mut loaded = probe()?;
    let name = scratch_name("root");
    let directory = Path::new(CGROUP_ROOT).join(&name);
    std::fs::create_dir(&directory)?;
    let guard = Created {
        directory: directory.clone(),
    };
    let records = cgroup_records(&mut loaded)?;
    let matching = named(&records, &name);
    assert_eq!(matching.len(), 1, "{records:?}");
    let record = matching.first().ok_or("no record")?;
    assert_eq!(record.path, format!("/{name}"));
    assert_eq!(record.level, 1);
    assert_eq!(record.id, std::fs::metadata(&directory)?.ino());
    drop(guard);
    Ok(())
}


#[test]
fn an_unprivileged_mkdir_gives_no_record() -> Result<(), Box<dyn Error>> {
    let mut loaded = probe()?;
    let parent_name = scratch_name("delegated");
    let parent = Path::new(CGROUP_ROOT).join(&parent_name);
    std::fs::create_dir(&parent)?;
    let parent_guard = Created { directory: parent.clone() };
    chown(&parent, Some(UNPRIVILEGED_ID), Some(UNPRIVILEGED_ID))?;
    let child = parent.join("child");
    let status = Command::new("setpriv")
        .arg(format!("--reuid={UNPRIVILEGED_ID}"))
        .arg(format!("--regid={UNPRIVILEGED_ID}"))
        .arg("--clear-groups")
        .arg("mkdir")
        .arg(&child)
        .status()?;
    assert!(status.success(), "the unprivileged mkdir failed: {status}");
    let child_guard = Created { directory: child.clone() };
    assert_eq!(std::fs::metadata(&child)?.uid(), UNPRIVILEGED_ID);
    let records = cgroup_records(&mut loaded)?;
    let matching = named(&records, &parent_name);
    assert_eq!(matching.len(), 1, "{records:?}");
    assert!(matching.iter().all(|record| !record.path.ends_with("child")), "{records:?}");
    drop(child_guard);
    drop(parent_guard);
    Ok(())
}


#[test]
fn a_mkdir_in_another_hierarchy_gives_no_record() -> Result<(), Box<dyn Error>> {
    let mut loaded = probe()?;
    let name = scratch_name("v1");
    let mount_point = std::env::temp_dir().join(&name);
    std::fs::create_dir(&mount_point)?;
    let status = Command::new("mount")
        .args(["-t", "cgroup", "-o"])
        .arg(format!("none,name={name}"))
        .arg("none")
        .arg(&mount_point)
        .status()?;
    let mounted = Mounted {
        directory: mount_point.clone(),
    };
    assert!(status.success(), "mounting the scratch hierarchy failed: {status}");
    let child = mount_point.join("child");
    std::fs::create_dir(&child)?;
    let child_guard = Created { directory: child };
    let records = cgroup_records(&mut loaded)?;
    assert!(named(&records, "child").is_empty(), "{records:?}");
    assert!(named(&records, &name).is_empty(), "{records:?}");
    drop(child_guard);
    drop(mounted);
    Ok(())
}
