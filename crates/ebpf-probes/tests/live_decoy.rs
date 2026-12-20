#![cfg(feature = "ebpf-live-test")]

use ebpf_probes::decoy::DecoyHit;
use ebpf_probes::decoy_fs::{resolve_one, DecoyFile, REAL_HOST};
use ebpf_probes::drain::{KernelDropped, ProbeDrain, ProbeDrained, MAX_DRAIN_PER_POLL};
use ebpf_probes::loader::{apply_decoys, attach_probes, drain_probes, prepare_exec_probe_from_bytes, Probe};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::record::FileRecord;
use ebpf_probes::shape::FILE_PROBE;
use ebpf_probes::types::DecoyKey;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;


const SCRATCH: &str = "/root/r01f3a-live";


const UNPRIVILEGED_ID: &str = "1000";


const ROOT_ONLY_MODE: u32 = 0o600;


const STORM_READS: u64 = 3000;


const MAP_LIMIT: u32 = 64;


const FLOOD_HELPER: &str = "import sys\nfor _ in range(int(sys.argv[2])):\n    open(sys.argv[1]).close()\n";


fn probe_for(own_tgid: u32) -> Result<Probe, Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut loaded = prepare_exec_probe_from_bytes(&bytes, own_tgid)?;
    attach_probes(&mut loaded)?;
    assert!(loaded.unavailable.is_empty(), "{:?}", loaded.unavailable);
    Ok(loaded)
}


fn directory() -> Result<PathBuf, Box<dyn Error>> {
    let directory = Path::new(SCRATCH).join(format!("run-{}", std::process::id()));
    if directory.exists() {
        fs::remove_dir_all(&directory)?;
    }
    fs::create_dir_all(&directory)?;
    Ok(directory)
}


fn decoy_held(path: &Path) -> Result<DecoyFile, Box<dyn Error>> {
    fs::write(path, b"AKIAFAKE\n")?;
    let text = path.to_str().ok_or("path")?;
    Ok(resolve_one(0, text, &REAL_HOST, &[])?.0)
}


fn decoy_at(path: &Path) -> Result<DecoyKey, Box<dyn Error>> {
    Ok(decoy_held(path)?.key)
}


struct View {
    records: Vec<FileRecord>,
    hits: Vec<DecoyHit>,
    kernel_dropped: u64,
}


fn file_entry(drains: Vec<ProbeDrain>) -> Result<View, Box<dyn Error>> {
    let entry = drains.into_iter().find(|entry| entry.name == FILE_PROBE.name).ok_or("no file drain")?;
    let hits = entry.decoy_hits.unwrap_or_else(Vec::new);
    match entry.drained {
        ProbeDrained::File(drained) => {
            let lost = match drained.report.kernel_dropped {
                KernelDropped::Counted(count) => Ok(count),
                other => Err(format!("{other:?}")),
            }?;
            Ok(View {
                records: drained.records,
                hits,
                kernel_dropped: lost,
            })
        }
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => Err("not a file drain".into()),
    }
}


fn drained(probe: &mut Probe) -> Result<View, Box<dyn Error>> {
    file_entry(drain_probes(probe, MAX_DRAIN_PER_POLL))
}


fn about(records: &[FileRecord], path: &Path) -> Vec<FileRecord> {
    let text = path.to_string_lossy();
    records.iter().filter(|record| record.path == text).cloned().collect()
}


#[test]
fn a_cat_of_a_decoy_makes_one_flagged_record_and_a_cat_of_another_file_makes_none() -> Result<(), Box<dyn Error>> {
    let (decoy, key) = decoy_path()?;
    let mut probe = probe_for(0)?;
    assert_eq!(apply_decoys(&mut probe, &[key]), 0);
    assert!(Command::new("cat").arg(&decoy).output()?.status.success());
    assert!(Command::new("cat").arg("/etc/hostname").output()?.status.success());
    let View { records, hits, .. } = drained(&mut probe)?;
    let ours = about(&records, &decoy);
    assert_eq!(ours.len(), 1, "{records:?}");
    assert!(ours
        .iter()
        .all(|record| record.decoy && record.device == key[0] && record.inode == u64::from(key[1])));
    assert!(about(&records, Path::new("/etc/hostname")).iter().all(|record| !record.decoy));
    assert_eq!(hits, [DecoyHit { key, hits: 1 }]);
    Ok(())
}


fn decoy_path() -> Result<(PathBuf, DecoyKey), Box<dyn Error>> {
    let path = directory()?.join("credentials");
    let key = decoy_at(&path)?;
    Ok((path, key))
}


#[test]
fn a_write_to_a_decoy_is_flagged_too() -> Result<(), Box<dyn Error>> {
    let (decoy, key) = decoy_path()?;
    let mut probe = probe_for(0)?;
    apply_decoys(&mut probe, &[key]);
    assert!(Command::new("touch").arg(&decoy).status()?.success());
    let View { records, .. } = drained(&mut probe)?;
    let ours = about(&records, &decoy);
    assert!(!ours.is_empty() && ours.iter().all(|record| record.decoy), "{records:?}");
    Ok(())
}


#[test]
fn the_agents_own_read_of_a_decoy_is_skipped_and_never_counted_as_a_hit() -> Result<(), Box<dyn Error>> {
    let (decoy, key) = decoy_path()?;
    let mut probe = probe_for(std::process::id())?;
    apply_decoys(&mut probe, &[key]);
    fs::read(&decoy)?;
    let View { records, hits, .. } = drained(&mut probe)?;
    assert!(about(&records, &decoy).is_empty(), "{records:?}");
    assert_eq!(hits, [DecoyHit { key, hits: 0 }]);
    assert!(Command::new("cat").arg(&decoy).status()?.success());
    let View {
        records: after, hits: later, ..
    } = drained(&mut probe)?;
    assert_eq!((about(&after, &decoy).len(), later), (1, vec![DecoyHit { key, hits: 1 }]));
    Ok(())
}


#[test]
fn an_unprivileged_read_of_a_root_only_decoy_is_denied_before_the_hook_and_leaves_no_record() -> Result<(), Box<dyn Error>> {
    let (decoy, key) = decoy_path()?;
    fs::set_permissions(&decoy, std::os::unix::fs::PermissionsExt::from_mode(ROOT_ONLY_MODE))?;
    let mut probe = probe_for(0)?;
    apply_decoys(&mut probe, &[key]);
    let denied = Command::new("setpriv")
        .args(["--reuid", UNPRIVILEGED_ID, "--regid", UNPRIVILEGED_ID, "--clear-groups", "cat"])
        .arg(&decoy)
        .output()?;
    assert!(!denied.status.success());
    let View { records, hits, .. } = drained(&mut probe)?;
    assert!(about(&records, &decoy).is_empty(), "{records:?}");
    assert_eq!(hits, [DecoyHit { key, hits: 0 }]);
    Ok(())
}


#[test]
fn a_replaced_decoy_is_seen_again_after_the_update_and_a_kept_decoy_keeps_its_count() -> Result<(), Box<dyn Error>> {
    let decoy = directory()?.join("credentials");
    let held = decoy_held(&decoy)?;
    let first = held.key;
    let mut probe = probe_for(0)?;
    apply_decoys(&mut probe, &[first]);
    assert!(Command::new("cat").arg(&decoy).status()?.success());
    fs::remove_file(&decoy)?;
    let second = decoy_at(&decoy)?;
    assert_ne!(first, second);
    assert_eq!(apply_decoys(&mut probe, &[first, second]), 0);
    let View { hits: kept, .. } = drained(&mut probe)?;
    assert!(kept.contains(&DecoyHit { key: first, hits: 1 }), "{kept:?}");
    assert_eq!(apply_decoys(&mut probe, &[second]), 0);
    assert!(Command::new("cat").arg(&decoy).status()?.success());
    let View { records, hits, .. } = drained(&mut probe)?;
    assert_eq!(about(&records, &decoy).len(), 1, "{records:?}");
    assert_eq!(hits, [DecoyHit { key: second, hits: 1 }]);
    assert_eq!(apply_decoys(&mut probe, &[]), 0);
    let View { hits: none, .. } = drained(&mut probe)?;
    assert!(none.is_empty());
    Ok(())
}


#[test]
fn the_sixty_fifth_key_is_refused_by_the_kernel_map_and_counted() -> Result<(), Box<dyn Error>> {
    let mut probe = probe_for(0)?;
    let keys: Vec<DecoyKey> = (0..=MAP_LIMIT).map(|index| [index + 1, index + 1, 0, 0]).collect();
    assert_eq!(apply_decoys(&mut probe, &keys), 1);
    let View { records: _, hits, .. } = drained(&mut probe)?;
    assert_eq!(hits.len(), usize::try_from(MAP_LIMIT)?);
    Ok(())
}


#[test]
fn a_flood_of_decoy_reads_is_counted_in_full_even_when_the_ring_drops_records() -> Result<(), Box<dyn Error>> {
    let (decoy, key) = decoy_path()?;
    let mut probe = probe_for(0)?;
    apply_decoys(&mut probe, &[key]);
    let flood = Command::new("python3")
        .args(["-I", "-c", FLOOD_HELPER])
        .arg(&decoy)
        .arg(STORM_READS.to_string())
        .status()?;
    assert!(flood.success());
    let View {
        records,
        hits,
        kernel_dropped,
    } = drained(&mut probe)?;
    assert_eq!(hits, [DecoyHit { key, hits: STORM_READS }]);
    let delivered = u64::try_from(about(&records, &decoy).len())?;
    assert!(
        delivered + kernel_dropped >= STORM_READS - delivered || delivered < STORM_READS,
        "{delivered} {kernel_dropped}"
    );
    assert!(delivered < STORM_READS, "the ring held every record: {delivered}");
    Ok(())
}
