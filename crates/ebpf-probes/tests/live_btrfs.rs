#![cfg(feature = "ebpf-live-test")]

use ebpf_probes::decoy_fs::{resolve_one, REAL_HOST};
use ebpf_probes::drain::{KernelDropped, ProbeDrained, MAX_DRAIN_PER_POLL};
use ebpf_probes::loader::{apply_decoys, attach_probes, drain_probes, prepare_exec_probe_from_bytes, Probe};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use ebpf_probes::shape::FILE_PROBE;
use std::error::Error;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;


const SCRATCH: &str = "/mnt/r01fl2-btrfs";


const IMAGE_BYTES: u64 = 256 * 1024 * 1024;


const UNPRIVILEGED_ID: &str = "1000";


const READS: u64 = 3000;


const MAX_COLLISION_FILES: u64 = 4096;


const FLOOD_HELPER: &str = "import sys\nfor _ in range(int(sys.argv[2])):\n    open(sys.argv[1]).close()\n";


struct Mounted {
    mount_point: PathBuf,
}


impl Drop for Mounted {
    fn drop(&mut self) {
        if !Command::new("umount")
            .arg(&self.mount_point)
            .status()
            .is_ok_and(|status| status.success())
        {
            tracing::warn!("umount of the btrfs scratch failed");
        }
    }
}


fn run(program: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let status = Command::new(program).args(args).status()?;
    status.success().then_some(()).ok_or_else(|| format!("{program} failed").into())
}


fn unprivileged(program: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let status = Command::new("setpriv")
        .args(["--reuid", UNPRIVILEGED_ID, "--regid", UNPRIVILEGED_ID, "--clear-groups", program])
        .args(args)
        .status()?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("{program} as uid {UNPRIVILEGED_ID} failed").into())
}


fn counted(dropped: KernelDropped) -> Result<u64, Box<dyn Error>> {
    match dropped {
        KernelDropped::Counted(count) => Ok(count),
        other => Err(format!("{other:?}").into()),
    }
}


fn file_dropped(drained: ProbeDrained) -> Result<u64, Box<dyn Error>> {
    match drained {
        ProbeDrained::File(found) => counted(found.report.kernel_dropped),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => Err("not a file drain".into()),
    }
}


fn probe() -> Result<Probe, Box<dyn Error>> {
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut loaded = prepare_exec_probe_from_bytes(&bytes, 0)?;
    attach_probes(&mut loaded)?;
    Ok(loaded)
}


#[test]
fn a_btrfs_subvolume_collision_fills_only_the_decoy_ring_and_names_the_loss() -> Result<(), Box<dyn Error>> {
    let root = Path::new(SCRATCH);
    if root.exists() {
        run("umount", &[SCRATCH])
            .inspect_err(|error| tracing::warn!("no earlier mount to remove: {error}"))
            .ok();
        fs::remove_dir_all(root)?;
    }
    fs::create_dir_all(root)?;
    let image = root.with_extension("img");
    fs::File::create(&image)?.set_len(IMAGE_BYTES)?;
    let image_text = image.to_str().ok_or("image")?;
    run("mkfs.btrfs", &["-q", image_text])?;
    run("mount", &["-o", "loop", image_text, SCRATCH])?;
    let _mounted = Mounted {
        mount_point: root.to_path_buf(),
    };
    let decoy_directory = root.join("d");
    fs::create_dir(&decoy_directory)?;
    let decoy = decoy_directory.join("credentials");
    fs::write(&decoy, b"AKIAFAKE\n")?;
    let held = resolve_one(0, decoy.to_str().ok_or("decoy")?, &REAL_HOST, &[])?.0;
    let user_directory = root.join("u");
    fs::create_dir(&user_directory)?;
    run("chown", &[UNPRIVILEGED_ID, user_directory.to_str().ok_or("user")?])?;
    let subvolume = user_directory.join("sv");
    unprivileged("btrfs", &["subvolume", "create", subvolume.to_str().ok_or("subvolume")?])?;
    let decoy_inode = fs::metadata(&decoy)?.ino();
    let collider = (0..MAX_COLLISION_FILES)
        .map(|index| subvolume.join(format!("f{index}")))
        .find_map(|path| {
            unprivileged("touch", &[path.to_str()?]).ok()?;
            fs::metadata(&path).ok().filter(|meta| meta.ino() == decoy_inode).map(|_| path)
        })
        .ok_or("no file of the subvolume reached the decoy's inode number")?;
    let mut loaded = probe()?;
    apply_decoys(&mut loaded, &[held.key]);
    let flood = Command::new("setpriv")
        .args([
            "--reuid",
            UNPRIVILEGED_ID,
            "--regid",
            UNPRIVILEGED_ID,
            "--clear-groups",
            "python3",
            "-I",
            "-c",
            FLOOD_HELPER,
        ])
        .arg(&collider)
        .arg(READS.to_string())
        .status()?;
    assert!(flood.success());
    let entry = drain_probes(&mut loaded, MAX_DRAIN_PER_POLL)
        .into_iter()
        .find(|entry| entry.name == FILE_PROBE.name)
        .ok_or("no file drain")?;
    let ring = entry.decoy_drained.ok_or("no decoy ring")?;
    let file_dropped = file_dropped(entry.drained)?;
    let delivered = u64::try_from(ring.records.len())?;
    assert!(
        counted(ring.report.kernel_dropped)? > 0,
        "the collision flood must overflow the decoy ring"
    );
    assert_eq!(delivered + counted(ring.report.kernel_dropped)?, READS);
    assert_eq!(file_dropped, 0);
    assert!(ring.records.iter().all(|record| record.decoy));
    Ok(())
}
