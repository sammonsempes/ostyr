use crate::types::TestResult;
use agent_linux::cgroup::{
    add_losses, answer_by_walk, apply_walk, ensure_ready, ingest, path_verdict, remember, resolve_all, resolve_one, uncertain_cause, walk_and_apply,
    Answer, CgroupIndex, CgroupInput, CgroupLosses, CgroupMode, Seed, Verdict, CAUSE_EVICTED, CAUSE_MKDIR_BEHIND, CAUSE_MKDIR_DROPPED,
    CAUSE_PROBE_UNAVAILABLE, CAUSE_SEED_TRUNCATED, CAUSE_WALK_FAILED, CAUSE_WALK_LIMITED, CAUSE_WALK_TRUNCATED, CGROUP_CACHE_ENTRIES,
    NANOS_PER_MILLI, NO_CGROUP_INPUT,
};
use agent_linux::cgroup_walk::{
    bound_name, child_path, dir_trusted, enter, next_of, open_root, read_failed, walk_runtime_roots, walk_with, Candidate, CgroupEnv, DirMeta, Next,
    WalkBound, WalkError, WalkOutcome, WalkState, CGROUP2_SUPER_MAGIC, CGROUP_ROOT_PATH, MAX_CGROUP_DIR_ENTRIES, MAX_CGROUP_WALK_DEPTH,
    MAX_CGROUP_WALK_DIRS, ROOT_UID,
};
use agent_linux::container::{Container, Lookup};
use ebpf_probes::drain::DrainReport;
use ebpf_probes::drain::{KernelDropped, RecursionMisses};
use ebpf_probes::record::{decode_exec, CgroupRecord, ExecRecord, FilenameStatus, EXEC_RECORD_BYTES};
use std::collections::BTreeSet;
use std::error::Error;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tempfile::{tempdir_in, TempDir};


const LEVEL_TWO: u32 = 2;


const LEVEL_THREE: u32 = 3;


const LEVEL_FOUR: u32 = 4;


const LEVEL_FIVE: u32 = 5;


const SHORT_ID_END: usize = 63;


const CUT_ID_END: usize = 40;


const OVERLONG_POD: usize = 65;


const MKDIR_ID: u64 = 5;


const OTHER_MKDIR_ID: u64 = 6;


const DEEP_LEVEL: u32 = 9;


const EXEC_PID: u32 = 7;


const THIRD_ID: u64 = 2;


const TWO_COUNT: u64 = 2;


const THREE_COUNT: u64 = 3;


const ID_OFFSET: u64 = 10;


const ROOT_MAGIC: u64 = 0x6367_7270;


const FOREIGN_INODE: u64 = 2;


const OTHER_DEVICE: u64 = 2;


const SLICE_SPREAD: usize = 100;


const HALF: u64 = 2;


const HALF_DIRS: usize = 2;


const QUARTER: u64 = 4;


const ID_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const ID_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


const SHOWN_A: &str = "0123456789ab";


const SHOWN_B: &str = "fedcba987654";


const SECOND: u64 = 1_000_000_000;


const START: u64 = 10 * SECOND;


const EXEC_TIME: u64 = 11 * SECOND;


const STALE_ID: u64 = 99_999;


const ONE_OVER: usize = 1;


const SPREAD: usize = 4;


const CLOCK_FILE: &str = ".clock";


fn file_clock(root: &Path) -> u64 {
    std::fs::read_to_string(root.join(CLOCK_FILE))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(START)
}


fn late_clock(_root: &Path) -> u64 {
    START + SECOND * SPREAD as u64
}


fn set_clock(tree: &Tree, value: u64) -> Result<(), Box<dyn Error>> {
    Ok(std::fs::write(tree.dir.path().join(CLOCK_FILE), value.to_string())?)
}


pub struct Tree {
    pub dir: TempDir,
    pub env: CgroupEnv,
}


fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}


fn tree() -> Result<Tree, Box<dyn Error>> {
    tree_with()
}


fn clocked_tree() -> Result<Tree, Box<dyn Error>> {
    tree_with()
}


fn tree_with() -> Result<Tree, Box<dyn Error>> {
    std::sync::LazyLock::force(&crate::support::ANCHOR);
    let dir = tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let magic = u64::try_from(rustix::fs::statfs(dir.path())?.f_type)?;
    let env = CgroupEnv {
        root: dir.path().to_path_buf(),
        fs_magic: magic,
        trusted_uid: own_uid(),
        now_ns: file_clock,
    };
    Ok(Tree { dir, env })
}


fn make(tree: &Tree, relative: &str) -> Result<u64, Box<dyn Error>> {
    let path = tree.dir.path().join(relative);
    std::fs::create_dir_all(&path)?;
    Ok(std::fs::metadata(&path)?.ino())
}


fn scope(id: &str) -> String {
    format!("system.slice/docker-{id}.scope")
}


fn container(shown: &str, runtime: &'static str) -> Container {
    Container {
        id: shown.to_owned(),
        runtime,
        full_id: [ID_A, ID_B].into_iter().find(|id| id.starts_with(shown)).map(str::to_owned),
        name: None,
    }
}


fn docker_a() -> Container {
    container(SHOWN_A, "docker")
}


pub fn exec(id: u64, time: u64) -> Result<ExecRecord, Box<dyn Error>> {
    Ok(ExecRecord {
        pid: EXEC_PID,
        cgroup_id: id,
        monotonic_ns: time,
        ..decode_exec(&[0; EXEC_RECORD_BYTES])?
    })
}


pub fn report(dropped: u64, refused: u64, pending: bool) -> DrainReport {
    DrainReport {
        delivered: 0,
        refused,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: KernelDropped::Counted(dropped),
        recursion_misses: RecursionMisses::Counted(0),
        more_pending: pending,
    }
}


pub fn mkdir(id: u64, level: u32, path: &str, status: FilenameStatus) -> CgroupRecord {
    CgroupRecord {
        id,
        level,
        path_status: status,
        path_length: u32::try_from(path.len() + 1).unwrap_or(0),
        path: path.to_owned(),
    }
}


fn verdict_id(level: u32, path: &str, cut: bool) -> Option<(String, &'static str)> {
    match path_verdict(level, path, cut) {
        Verdict::Container(found) => Some((found.id, found.runtime)),
        Verdict::Other | Verdict::CutUnresolved => None,
    }
}


fn shown_a(runtime: &'static str) -> Option<(String, &'static str)> {
    Some((SHOWN_A.to_owned(), runtime))
}


#[test]
fn the_grammar_labels_each_runtime_at_its_fixed_level() -> TestResult {
    assert_eq!(
        verdict_id(LEVEL_TWO, &format!("/system.slice/docker-{ID_A}.scope"), false),
        shown_a("docker")
    );
    assert_eq!(
        verdict_id(LEVEL_TWO, &format!("/system.slice/cri-containerd-{ID_A}.scope"), false),
        shown_a("containerd")
    );
    assert_eq!(
        verdict_id(LEVEL_TWO, &format!("/system.slice/crio-{ID_A}.scope"), false),
        shown_a("cri-o")
    );
    assert_eq!(
        verdict_id(LEVEL_TWO, &format!("/machine.slice/libpod-{ID_A}.scope"), false),
        shown_a("podman")
    );
    assert_eq!(verdict_id(LEVEL_TWO, &format!("/docker/{ID_A}"), false), shown_a("docker"));
    assert_eq!(
        verdict_id(
            LEVEL_FOUR,
            &format!("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podab_cd.slice/cri-containerd-{ID_A}.scope"),
            false
        ),
        shown_a("containerd")
    );
    assert_eq!(
        verdict_id(LEVEL_THREE, &format!("/kubepods.slice/kubepods-podab_cd.slice/crio-{ID_A}.scope"), false),
        shown_a("cri-o")
    );
    assert_eq!(
        verdict_id(LEVEL_FOUR, &format!("/kubepods/besteffort/pod1234-ab/{ID_A}"), false),
        shown_a("kubernetes")
    );
    assert_eq!(
        verdict_id(LEVEL_THREE, &format!("/kubepods/pod1234-ab/{ID_A}"), false),
        shown_a("kubernetes")
    );
    Ok(())
}


#[test]
fn a_container_name_anywhere_else_is_not_a_container() -> TestResult {
    let scope_name = format!("docker-{ID_A}.scope");
    let refused = [
        (LEVEL_THREE, format!("/system.slice/foo.service/{scope_name}")),
        (
            LEVEL_FIVE,
            format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{scope_name}"),
        ),
        (LEVEL_TWO, format!("/user.slice/{scope_name}")),
        (LEVEL_TWO, format!("/machine.slice/{scope_name}")),
        (LEVEL_TWO, format!("/docker/{}", &ID_A[..SHORT_ID_END])),
        (LEVEL_TWO, format!("/system.slice/docker-{}.scope", ID_A.to_uppercase())),
        (LEVEL_THREE, format!("/system.slice/{scope_name}")),
        (1, format!("/system.slice/{scope_name}")),
        (LEVEL_TWO, format!("system.slice/{scope_name}")),
        (LEVEL_TWO, format!("/system.slice//{scope_name}")),
        (0, "/".to_owned()),
        (LEVEL_TWO, "/system.slice/\\xc3\\xa9".to_owned()),
        (
            LEVEL_FOUR,
            format!("/kubepods.slice/kubepods-gold.slice/kubepods-gold-podx.slice/{scope_name}"),
        ),
        (
            LEVEL_FOUR,
            format!("/kubepods.slice/kubepods-burstable.slice/kubepods-besteffort-podx.slice/{scope_name}"),
        ),
        (LEVEL_THREE, format!("/kubepods.slice/kubepods-pod.slice/{scope_name}")),
        (
            LEVEL_THREE,
            format!("/kubepods.slice/kubepods-pod{}.slice/{scope_name}", "x".repeat(OVERLONG_POD)),
        ),
        (LEVEL_THREE, format!("/kubepods.slice/kubepods-pod a.slice/{scope_name}")),
        (LEVEL_FOUR, format!("/kubepods/gold/pod1/{ID_A}")),
        (LEVEL_FOUR, format!("/kubepods/besteffort/xod1/{ID_A}")),
        (LEVEL_THREE, format!("/kubepods/podx/{}", &ID_A[1..])),
        (LEVEL_THREE, format!("/kubepods/xod1/{ID_A}")),
    ];
    refused
        .iter()
        .for_each(|(level, path)| assert_eq!(path_verdict(*level, path, false), Verdict::Other, "{path}"));
    Ok(())
}


#[test]
fn every_deeper_cgroup_belongs_to_the_outermost_container() -> TestResult {
    let outer = format!("/system.slice/docker-{ID_A}.scope");
    assert_eq!(verdict_id(LEVEL_THREE, &format!("{outer}/docker-{ID_B}.scope"), false), shown_a("docker"));
    assert_eq!(verdict_id(LEVEL_THREE, &format!("{outer}/init.scope"), false), shown_a("docker"));
    assert_eq!(verdict_id(LEVEL_FOUR, &format!("{outer}/a/b"), false), shown_a("docker"));
    Ok(())
}


#[test]
fn a_cut_path_is_labelled_only_when_the_anchored_segment_ended_inside_the_copy() -> TestResult {
    let complete = format!("/system.slice/docker-{ID_A}.scope/deep");
    assert_eq!(verdict_id(0, &format!("{complete}/part"), true), shown_a("docker"));
    assert_eq!(
        path_verdict(0, &format!("/system.slice/docker-{}", &ID_A[..CUT_ID_END]), true),
        Verdict::CutUnresolved
    );
    assert_eq!(path_verdict(0, "/system.slice/foo.service/sub", true), Verdict::CutUnresolved);
    assert_eq!(
        path_verdict(0, &format!("/system.slice/docker-{ID_A}.scope"), true),
        Verdict::CutUnresolved
    );
    assert_eq!(path_verdict(0, &format!("/docker/{ID_A}"), true), Verdict::CutUnresolved);
    assert_eq!(path_verdict(0, "/user.slice/user-1000.slice/user@1000.service/ap", true), Verdict::Other);
    assert_eq!(path_verdict(0, "", true), Verdict::Other);
    Ok(())
}


#[test]
fn the_index_keeps_at_most_the_cache_bound_and_evicts_the_least_recently_used() -> TestResult {
    let filled = (0..CGROUP_CACHE_ENTRIES as u64).fold(CgroupIndex::default(), |index, id| remember(index, id, docker_a()));
    assert_eq!((filled.containers.len(), filled.evicted), (CGROUP_CACHE_ENTRIES, false));
    let (touched, found) = {
        let answer = resolve_one(
            CgroupIndex {
                mode: CgroupMode::V2,
                ..filled
            },
            &tree()?.env,
            &exec(0, EXEC_TIME)?,
            false,
            &mut CgroupLosses::default(),
        );
        (answer.0, answer.1)
    };
    assert_eq!(found, Answer::Proc);
    let again = remember(touched, CGROUP_CACHE_ENTRIES as u64, docker_a());
    assert_eq!((again.containers.len(), again.evicted), (CGROUP_CACHE_ENTRIES, true));
    assert!(!again.containers.contains_key(&0));
    assert!(again.containers.contains_key(&(CGROUP_CACHE_ENTRIES as u64)));
    let same = remember(again, 1, docker_a());
    assert_eq!(same.containers.len(), CGROUP_CACHE_ENTRIES);
    Ok(())
}


#[test]
fn a_used_entry_outlives_an_older_unused_one() -> TestResult {
    let tree = tree()?;
    let full = (0..CGROUP_CACHE_ENTRIES as u64).fold(
        CgroupIndex {
            mode: CgroupMode::V2,
            seed: Seed::Complete,
            probe_attached: true,
            ..CgroupIndex::default()
        },
        |index, id| remember(index, id, docker_a()),
    );
    let (used, answer) = resolve_one(full, &tree.env, &exec(0, EXEC_TIME)?, false, &mut CgroupLosses::default());
    assert_eq!(answer, Answer::Proc);
    let (touched, found) = resolve_one(used, &tree.env, &exec(1, EXEC_TIME)?, false, &mut CgroupLosses::default());
    assert_eq!(found, Answer::Found(docker_a()));
    let evicting = remember(touched, STALE_ID, docker_a());
    assert!(evicting.containers.contains_key(&1));
    assert!(!evicting.containers.contains_key(&0) && evicting.containers.contains_key(&THIRD_ID));
    Ok(())
}


#[test]
fn a_mkdir_record_is_remembered_and_every_loss_makes_the_misses_uncertain() -> TestResult {
    let path = format!("/system.slice/docker-{ID_A}.scope");
    let good = [
        mkdir(MKDIR_ID, LEVEL_TWO, &path, FilenameStatus::Complete),
        mkdir(OTHER_MKDIR_ID, LEVEL_TWO, "/user.slice/x", FilenameStatus::Complete),
    ];
    let clean = report(0, 0, false);
    let input = CgroupInput {
        report: Some(&clean),
        records: &good,
        attached: true,
    };
    let (index, behind, losses) = ingest(CgroupIndex::default(), &input);
    assert!(index.containers.contains_key(&MKDIR_ID) && !index.containers.contains_key(&OTHER_MKDIR_ID));
    assert!(index.probe_attached && !index.mkdir_lost && !behind);
    assert_eq!(losses, CgroupLosses::default());
    let dropped = report(1, 0, false);
    let refused = report(0, 1, false);
    let busy = report(0, 0, true);
    let drops = [&dropped, &refused].map(|found| {
        ingest(
            CgroupIndex::default(),
            &CgroupInput {
                report: Some(found),
                records: &[],
                attached: true,
            },
        )
        .0
        .mkdir_lost
    });
    assert_eq!(drops, [true, true]);
    let (_, behind_now, _) = ingest(
        CgroupIndex::default(),
        &CgroupInput {
            report: Some(&busy),
            records: &[],
            attached: true,
        },
    );
    assert!(behind_now);
    let unreadable = [mkdir(MKDIR_ID, LEVEL_TWO, "", FilenameStatus::ReadError)];
    let (lost, _, _) = ingest(
        CgroupIndex::default(),
        &CgroupInput {
            report: Some(&clean),
            records: &unreadable,
            attached: true,
        },
    );
    assert!(lost.mkdir_lost);
    let kept = ingest(lost, &input).0;
    assert!(kept.mkdir_lost, "a loss is never forgotten");
    let cut = [mkdir(MKDIR_ID, DEEP_LEVEL, "/system.slice/docker-0123", FilenameStatus::Cut)];
    let (_, _, cut_losses) = ingest(
        CgroupIndex::default(),
        &CgroupInput {
            report: Some(&clean),
            records: &cut,
            attached: true,
        },
    );
    assert_eq!(cut_losses.path_cut, 1);
    let (no_probe, _, _) = ingest(CgroupIndex::default(), &NO_CGROUP_INPUT);
    assert!(!no_probe.probe_attached);
    Ok(())
}


#[test]
fn the_cause_of_an_uncertain_miss_is_named_in_a_fixed_order() -> TestResult {
    let sure = CgroupIndex {
        probe_attached: true,
        seed: Seed::Complete,
        ..CgroupIndex::default()
    };
    assert_eq!(uncertain_cause(&sure, false), None);
    assert_eq!(
        uncertain_cause(
            &CgroupIndex {
                probe_attached: false,
                ..sure.clone()
            },
            false
        ),
        Some(CAUSE_PROBE_UNAVAILABLE)
    );
    assert_eq!(
        uncertain_cause(
            &CgroupIndex {
                mkdir_lost: true,
                ..sure.clone()
            },
            false
        ),
        Some(CAUSE_MKDIR_DROPPED)
    );
    assert_eq!(
        uncertain_cause(
            &CgroupIndex {
                seed: Seed::Truncated,
                ..sure.clone()
            },
            false
        ),
        Some(CAUSE_SEED_TRUNCATED)
    );
    assert_eq!(
        uncertain_cause(
            &CgroupIndex {
                seed: Seed::Pending,
                ..sure.clone()
            },
            false
        ),
        Some(CAUSE_SEED_TRUNCATED)
    );
    assert_eq!(
        uncertain_cause(
            &CgroupIndex {
                evicted: true,
                ..sure.clone()
            },
            false
        ),
        Some(CAUSE_EVICTED)
    );
    assert_eq!(uncertain_cause(&sure, true), Some(CAUSE_MKDIR_BEHIND));
    Ok(())
}


fn ready(tree: &Tree) -> Result<(CgroupIndex, CgroupLosses), Box<dyn Error>> {
    set_clock(tree, START)?;
    let mut losses = CgroupLosses::default();
    let index = ensure_ready(
        CgroupIndex {
            probe_attached: true,
            ..CgroupIndex::default()
        },
        &tree.env,
        &mut losses,
    );
    Ok((index, losses))
}


#[test]
fn a_container_that_exists_before_the_agent_starts_is_labelled_by_the_seed() -> TestResult {
    let tree = clocked_tree()?;
    let id = make(&tree, &scope(ID_A))?;
    make(&tree, "user.slice/user-1000.slice")?;
    let (index, losses) = ready(&tree)?;
    assert_eq!((index.mode, index.seed), (CgroupMode::V2, Seed::Complete));
    assert_eq!(losses, CgroupLosses::default());
    assert_eq!(index.containers.get(&id).map(|entry| entry.container.clone()), Some(docker_a()));
    let (_, answer) = resolve_one(index, &tree.env, &exec(id, EXEC_TIME)?, false, &mut CgroupLosses::default());
    assert_eq!(answer, Answer::Found(docker_a()));
    Ok(())
}


#[test]
fn a_miss_is_the_host_when_nothing_was_lost_and_no_walk_runs() -> TestResult {
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    let before = index.last_walk_ns;
    let late = make(&tree, "system.slice/late.service")?;
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let (after, answer) = resolve_one(index, &tree.env, &exec(late, EXEC_TIME)?, false, &mut CgroupLosses::default());
    assert_eq!(answer, Answer::Host);
    assert_eq!(after.last_walk_ns, before);
    Ok(())
}


#[test]
fn an_unprivileged_user_delegated_subtree_and_a_user_slice_are_never_entered() -> TestResult {
    let tree = tree()?;
    let hidden = make(
        &tree,
        &format!("user.slice/user-1000.slice/user@1000.service/app.slice/docker-{ID_A}.scope"),
    )?;
    let outcome = walk_runtime_roots(&tree.env)?;
    assert!(!outcome.seen.contains(&hidden));
    assert!(outcome.containers.is_empty());
    let untrusted = CgroupEnv {
        trusted_uid: own_uid().wrapping_add(1),
        ..tree.env.clone()
    };
    assert_eq!(walk_runtime_roots(&untrusted).err(), Some(WalkError::Untrusted));
    let foreign = DirMeta {
        dev: 1,
        uid: own_uid().wrapping_add(1),
        ino: FOREIGN_INODE,
        directory: true,
    };
    assert!(!dir_trusted(&foreign, 1, own_uid()));
    assert!(dir_trusted(&DirMeta { uid: own_uid(), ..foreign }, 1, own_uid()));
    assert!(!dir_trusted(
        &DirMeta {
            uid: own_uid(),
            dev: OTHER_DEVICE,
            ..foreign
        },
        1,
        own_uid()
    ));
    assert!(!dir_trusted(
        &DirMeta {
            uid: own_uid(),
            directory: false,
            ..foreign
        },
        1,
        own_uid()
    ));
    Ok(())
}


#[test]
fn a_directory_owned_by_another_user_is_neither_entered_nor_labelled() -> TestResult {
    let tree = tree()?;
    let id = make(&tree, &scope(ID_A))?;
    let chowned = rustix::fs::chown(
        tree.dir.path().join(scope(ID_A)),
        Some(rustix::fs::Uid::from_raw(own_uid().wrapping_add(1))),
        None,
    );
    if chowned.is_ok() {
        let outcome = walk_runtime_roots(&tree.env)?;
        assert!(!outcome.seen.contains(&id) && outcome.containers.is_empty());
        assert_eq!(outcome.skipped, 1);
    }
    Ok(())
}


#[test]
fn a_symlink_is_never_followed() -> TestResult {
    let tree = tree()?;
    let outside = tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let hidden = std::fs::metadata(outside.path())?.ino();
    std::fs::create_dir_all(tree.dir.path().join("system.slice"))?;
    std::os::unix::fs::symlink(outside.path(), tree.dir.path().join("system.slice/link"))?;
    std::os::unix::fs::symlink(outside.path(), tree.dir.path().join("docker"))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    assert!(!outcome.seen.contains(&hidden));
    Ok(())
}


#[test]
fn a_nested_container_is_labelled_as_the_outermost_one() -> TestResult {
    let tree = tree()?;
    let outer = make(&tree, &scope(ID_A))?;
    let inner = make(&tree, &format!("{}/docker-{ID_B}.scope", scope(ID_A)))?;
    let pods = make(&tree, &format!("kubepods.slice/kubepods-pod1.slice/cri-containerd-{ID_B}.scope"))?;
    let bare = make(&tree, &format!("docker/{ID_B}"))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    let found: std::collections::BTreeMap<u64, String> = outcome.containers.iter().map(|(id, found)| (*id, found.id.clone())).collect();
    assert_eq!(found.get(&outer).map(String::as_str), Some(SHOWN_A));
    assert_eq!(found.get(&inner).map(String::as_str), Some(SHOWN_A));
    assert_eq!(found.get(&pods).map(String::as_str), Some(SHOWN_B));
    assert_eq!(found.get(&bare).map(String::as_str), Some(SHOWN_B));
    assert_eq!(outcome.truncated, None);
    Ok(())
}


#[test]
fn a_directory_over_the_entry_bound_cuts_the_walk_by_name() -> TestResult {
    let tree = tree()?;
    (0..=MAX_CGROUP_DIR_ENTRIES).try_for_each(|number| std::fs::create_dir_all(tree.dir.path().join(format!("system.slice/s{number}"))))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    assert_eq!(outcome.truncated, Some(WalkBound::Entries));
    assert_eq!(bound_name(WalkBound::Entries), "entries");
    Ok(())
}


#[test]
fn a_tree_deeper_than_the_depth_bound_cuts_the_walk_by_name() -> TestResult {
    let tree = tree()?;
    let deep: Vec<String> = (0..=MAX_CGROUP_WALK_DEPTH).map(|level| format!("d{level}")).collect();
    make(&tree, &format!("system.slice/{}", deep.join("/")))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    assert_eq!(outcome.truncated, Some(WalkBound::Depth));
    assert_eq!(bound_name(WalkBound::Depth), "depth");
    Ok(())
}


#[test]
fn more_directories_than_the_bound_cut_the_walk_by_name() -> TestResult {
    let tree = tree()?;
    let per_root = MAX_CGROUP_WALK_DIRS / HALF_DIRS - SPREAD * SLICE_SPREAD;
    ["system.slice", "machine.slice", "kubepods.slice"]
        .iter()
        .try_for_each(|root| (0..per_root).try_for_each(|number| std::fs::create_dir_all(tree.dir.path().join(format!("{root}/m{number}")))))?;
    std::fs::create_dir_all(tree.dir.path().join("docker/extra"))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    assert_eq!(outcome.truncated, Some(WalkBound::Dirs));
    assert!(outcome.seen.len() <= MAX_CGROUP_WALK_DIRS);
    assert_eq!(bound_name(WalkBound::Dirs), "dirs");
    assert_eq!(bound_name(WalkBound::Read), "read");
    Ok(())
}


#[test]
fn a_walk_that_runs_out_of_steps_is_cut() -> TestResult {
    let tree = tree()?;
    make(&tree, &scope(ID_A))?;
    let outcome = walk_with(&tree.env, ONE_OVER)?;
    assert_eq!(outcome.truncated, Some(WalkBound::Entries));
    Ok(())
}


#[test]
fn the_root_must_be_a_cgroup2_mount_a_directory_and_trusted() -> TestResult {
    let tree = tree()?;
    let wrong_magic = CgroupEnv {
        fs_magic: CGROUP2_SUPER_MAGIC,
        ..tree.env.clone()
    };
    assert_eq!(open_root(&wrong_magic).err(), Some(WalkError::NotCgroup2));
    let missing = CgroupEnv {
        root: tree.dir.path().join("absent"),
        ..tree.env.clone()
    };
    assert!(matches!(open_root(&missing).err(), Some(WalkError::Open(_))));
    let file = tree.dir.path().join("file");
    std::fs::write(&file, b"x")?;
    assert!(matches!(
        open_root(&CgroupEnv {
            root: file,
            ..tree.env.clone()
        })
        .err(),
        Some(WalkError::Open(_))
    ));
    std::os::unix::fs::symlink(tree.dir.path(), tree.dir.path().join("self"))?;
    assert!(matches!(
        open_root(&CgroupEnv {
            root: tree.dir.path().join("self"),
            ..tree.env.clone()
        })
        .err(),
        Some(WalkError::Open(_))
    ));
    assert_eq!(CGROUP_ROOT_PATH, "/sys/fs/cgroup");
    assert_eq!(ROOT_UID, 0);
    assert_eq!(child_path("/a", "b"), "/a/b");
    Ok(())
}


#[test]
fn an_unreadable_frame_and_a_dot_entry_are_handled_by_the_entry_filter() -> TestResult {
    let named = |name: &str, directory: bool| Candidate {
        name: Some(name.to_owned()),
        directory,
    };
    assert!(agent_linux::cgroup_walk::worth_opening(&named("system.slice", true), 0).is_some());
    assert!(agent_linux::cgroup_walk::worth_opening(&named("user.slice", true), 0).is_none());
    assert!(agent_linux::cgroup_walk::worth_opening(&named("user.slice", true), 1).is_some());
    assert!(agent_linux::cgroup_walk::worth_opening(&named("cgroup.procs", false), 1).is_none());
    assert!(agent_linux::cgroup_walk::worth_opening(&named(".", true), 1).is_none());
    assert!(agent_linux::cgroup_walk::worth_opening(&named("..", true), 1).is_none());
    assert!(agent_linux::cgroup_walk::worth_opening(&Candidate { name: None, directory: true }, 1).is_none());
    assert!(matches!(next_of(Some(Err(rustix::io::Errno::IO))), Next::Finished(Some(WalkBound::Read))));
    assert!(matches!(next_of(None), Next::Finished(None)));
    assert!(matches!(next_of(Some(Ok(named("a", true)))), Next::Entry(_)));
    assert!(matches!(read_failed(rustix::io::Errno::IO), Next::Finished(Some(WalkBound::Read))));
    let empty = WalkState {
        stack: Vec::new(),
        out: WalkOutcome::default(),
        opened: 0,
        root_dev: 0,
        trusted_uid: 0,
    };
    assert_eq!(enter(empty, "system.slice").out, WalkOutcome::default());
    Ok(())
}


#[test]
fn a_miss_after_a_drop_is_found_by_a_walk_when_the_cgroup_still_exists() -> TestResult {
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    let lost = CgroupIndex { mkdir_lost: true, ..index };
    let id = make(&tree, &scope(ID_A))?;
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let mut losses = CgroupLosses::default();
    let (after, answer) = resolve_one(lost, &tree.env, &exec(id, EXEC_TIME)?, false, &mut losses);
    assert_eq!(answer, Answer::Found(docker_a()));
    assert_eq!(losses.unresolved, 0);
    assert!(after.containers.contains_key(&id));
    Ok(())
}


#[test]
fn an_id_a_complete_later_walk_did_not_see_is_unresolved_with_the_named_cause() -> TestResult {
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    let host = make(&tree, "system.slice/ssh.service")?;
    let lost = CgroupIndex { mkdir_lost: true, ..index };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let mut losses = CgroupLosses::default();
    let (walked, gone) = resolve_one(lost, &tree.env, &exec(STALE_ID, EXEC_TIME)?, false, &mut losses);
    assert_eq!(gone, Answer::Unresolved(CAUSE_MKDIR_DROPPED));
    assert_eq!((losses.unresolved, losses.causes.get(CAUSE_MKDIR_DROPPED)), (1, Some(&1)));
    let (_, seen) = resolve_one(walked, &tree.env, &exec(host, EXEC_TIME)?, false, &mut losses);
    assert_eq!(seen, Answer::Host);
    assert_eq!(losses.unresolved, 1);
    Ok(())
}


#[test]
fn a_walk_older_than_the_exec_never_gives_an_absent_answer() -> TestResult {
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    let lost = CgroupIndex { mkdir_lost: true, ..index };
    let after_walk = START + SECOND / HALF;
    set_clock(&tree, after_walk)?;
    let mut losses = CgroupLosses::default();
    let (kept, answer) = answer_by_walk(lost, &tree.env, &exec(STALE_ID, after_walk + SECOND / QUARTER)?, false, &mut losses);
    assert_eq!(answer, Answer::Unresolved(CAUSE_WALK_LIMITED));
    assert_eq!(kept.last_walk_ns, Some(START));
    assert_eq!(MIN_MILLIS * NANOS_PER_MILLI, SECOND);
    Ok(())
}


const MIN_MILLIS: u64 = 1000;


#[test]
fn a_truncated_walk_gives_no_negative_answer_and_is_never_cached() -> TestResult {
    let _log = crate::support::scoped_logging();
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    (0..=MAX_CGROUP_DIR_ENTRIES).try_for_each(|number| std::fs::create_dir_all(tree.dir.path().join(format!("system.slice/s{number}"))))?;
    let lost = CgroupIndex {
        mkdir_lost: true,
        seen_from_ns: None,
        seen: BTreeSet::new(),
        ..index
    };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let mut losses = CgroupLosses::default();
    let (after, answer) = resolve_one(lost, &tree.env, &exec(STALE_ID, EXEC_TIME)?, false, &mut losses);
    assert_eq!(answer, Answer::Unresolved(CAUSE_WALK_TRUNCATED));
    assert_eq!((after.seen_from_ns, after.seen.len(), losses.walk_truncated), (None, 0, 1));
    Ok(())
}


#[test]
fn an_older_complete_walk_followed_by_a_truncated_walk_gives_no_absent_answer() -> TestResult {
    let _log = crate::support::scoped_logging();
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    assert_eq!(index.seen_from_ns, Some(START));
    (0..=MAX_CGROUP_DIR_ENTRIES).try_for_each(|number| std::fs::create_dir_all(tree.dir.path().join(format!("system.slice/s{number}"))))?;
    let evicted = CgroupIndex { evicted: true, ..index };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let mut losses = CgroupLosses::default();
    let (after, answer) = resolve_one(evicted, &tree.env, &exec(STALE_ID, EXEC_TIME)?, false, &mut losses);
    assert_eq!(answer, Answer::Unresolved(CAUSE_WALK_TRUNCATED));
    assert_eq!((losses.walk_truncated, losses.unresolved), (1, 1));
    assert_eq!(losses.causes.get(CAUSE_WALK_TRUNCATED), Some(&1));
    assert_eq!(after.seen_from_ns, Some(START));
    Ok(())
}


#[test]
fn a_container_found_again_by_a_walk_after_an_eviction() -> TestResult {
    let tree = clocked_tree()?;
    let id = make(&tree, &scope(ID_A))?;
    let (index, _) = ready(&tree)?;
    let evicted = CgroupIndex {
        containers: std::collections::BTreeMap::new(),
        evicted: true,
        seen_from_ns: None,
        ..index
    };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let (_, answer) = resolve_one(evicted, &tree.env, &exec(id, EXEC_TIME)?, false, &mut CgroupLosses::default());
    assert_eq!(answer, Answer::Found(docker_a()));
    Ok(())
}


#[test]
fn a_root_that_is_not_cgroup2_keeps_the_proc_path_and_is_counted_once() -> TestResult {
    let _log = crate::support::scoped_logging();
    let tree = tree()?;
    let other = CgroupEnv {
        fs_magic: CGROUP2_SUPER_MAGIC,
        ..tree.env.clone()
    };
    let records = [exec(MKDIR_ID, EXEC_TIME)?, exec(0, EXEC_TIME)?];
    let refs: Vec<&ExecRecord> = records.iter().collect();
    let (index, lookups, losses) = resolve_all(CgroupIndex::default(), &other, &refs, false, &|_| Lookup::Gone);
    assert_eq!(index.mode, CgroupMode::Other);
    assert_eq!(lookups, [Lookup::Gone, Lookup::Gone]);
    assert_eq!(losses.mode_other, 1);
    let (again, _, again_losses) = resolve_all(index, &other, &refs, false, &|_| Lookup::Gone);
    assert_eq!((again.mode, again_losses.mode_other), (CgroupMode::Other, 0));
    Ok(())
}


#[test]
fn a_zero_id_and_a_record_set_without_ids_never_touch_the_cgroup_root() -> TestResult {
    let tree = tree()?;
    let missing = CgroupEnv {
        root: tree.dir.path().join("absent"),
        ..tree.env.clone()
    };
    let records = [exec(0, EXEC_TIME)?];
    let refs: Vec<&ExecRecord> = records.iter().collect();
    let (index, lookups, losses) = resolve_all(CgroupIndex::default(), &missing, &refs, false, &|_| Lookup::Absent);
    assert_eq!(
        (index.mode, lookups, losses),
        (CgroupMode::Unknown, vec![Lookup::Absent], CgroupLosses::default())
    );
    Ok(())
}


#[test]
fn every_lookup_of_a_drain_resolves_through_the_index_and_unresolved_ones_have_no_container() -> TestResult {
    let tree = clocked_tree()?;
    let id = make(&tree, &scope(ID_A))?;
    set_clock(&tree, START)?;
    let records = [exec(id, EXEC_TIME)?, exec(STALE_ID, EXEC_TIME)?];
    let refs: Vec<&ExecRecord> = records.iter().collect();
    let attached = CgroupIndex {
        probe_attached: true,
        mkdir_lost: true,
        ..CgroupIndex::default()
    };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let (_, lookups, losses) = resolve_all(attached, &tree.env, &refs, false, &|_| Lookup::Unreadable);
    assert_eq!(lookups, [Lookup::Found(docker_a()), Lookup::Absent]);
    assert_eq!(losses.unresolved, 1);
    Ok(())
}


#[test]
fn a_walk_that_cannot_open_the_root_is_counted_and_never_a_negative_answer() -> TestResult {
    let _log = crate::support::scoped_logging();
    let tree = clocked_tree()?;
    let (index, _) = ready(&tree)?;
    let broken = CgroupEnv {
        root: tree.dir.path().join("gone"),
        now_ns: late_clock,
        ..tree.env.clone()
    };
    let lost = CgroupIndex {
        mkdir_lost: true,
        seen_from_ns: None,
        ..index
    };
    set_clock(&tree, START + SECOND * SPREAD as u64)?;
    let mut losses = CgroupLosses::default();
    let (after, answer) = resolve_one(lost, &broken, &exec(STALE_ID, EXEC_TIME)?, false, &mut losses);
    assert_eq!(answer, Answer::Unresolved(CAUSE_WALK_FAILED));
    assert_eq!(losses.walk_failed, 1);
    let mut again = CgroupLosses::default();
    let (pending, _) = walk_and_apply(CgroupIndex::default(), &broken, &mut again);
    assert_eq!(pending.seed, Seed::Truncated);
    let (kept, _) = walk_and_apply(
        CgroupIndex {
            seed: Seed::Complete,
            ..after
        },
        &broken,
        &mut again,
    );
    assert_eq!(kept.seed, Seed::Complete);
    Ok(())
}


#[test]
fn a_complete_walk_clears_the_eviction_only_when_the_index_is_not_full() -> TestResult {
    let tree = tree()?;
    make(&tree, &scope(ID_A))?;
    let outcome = walk_runtime_roots(&tree.env)?;
    let mut losses = CgroupLosses::default();
    let cleared = apply_walk(
        CgroupIndex {
            evicted: true,
            ..CgroupIndex::default()
        },
        outcome.clone(),
        START,
        &mut losses,
    );
    assert!(!cleared.evicted);
    let full = (0..CGROUP_CACHE_ENTRIES as u64).fold(
        CgroupIndex {
            evicted: true,
            ..CgroupIndex::default()
        },
        |index, id| remember(index, id + ID_OFFSET, docker_a()),
    );
    let kept = apply_walk(full, outcome, START, &mut losses);
    assert!(kept.evicted);
    Ok(())
}


#[test]
fn the_production_environment_names_the_real_cgroup2_mount() -> TestResult {
    let production = agent_linux::app::production_cgroup_env();
    assert_eq!(production.root, Path::new("/sys/fs/cgroup"));
    assert_eq!((production.fs_magic, production.trusted_uid), (CGROUP2_SUPER_MAGIC, ROOT_UID));
    assert!((production.now_ns)(&production.root) > 0);
    assert_eq!(CGROUP2_SUPER_MAGIC, ROOT_MAGIC);
    Ok(())
}


pub const STREAM_ONLY_ID: u64 = 4_242_424;


pub fn tree_parts() -> Result<Tree, Box<dyn Error>> {
    tree()
}


#[test]
fn a_first_walk_that_is_cut_leaves_the_seed_truncated_and_the_loss_counts_add_up() -> TestResult {
    let _log = crate::support::scoped_logging();
    let tree = clocked_tree()?;
    (0..=MAX_CGROUP_DIR_ENTRIES).try_for_each(|number| std::fs::create_dir_all(tree.dir.path().join(format!("system.slice/s{number}"))))?;
    let (index, losses) = ready(&tree)?;
    assert_eq!(index.seed, Seed::Truncated);
    assert_eq!(losses.walk_truncated, 1);
    let first = CgroupLosses {
        causes: [(CAUSE_EVICTED, 1)].into_iter().collect(),
        ..CgroupLosses::default()
    };
    let second = CgroupLosses {
        causes: [(CAUSE_EVICTED, TWO_COUNT), (CAUSE_WALK_FAILED, 1)].into_iter().collect(),
        unresolved: THREE_COUNT,
        ..CgroupLosses::default()
    };
    let total = add_losses(first, second);
    assert_eq!(
        (total.unresolved, total.causes.get(CAUSE_EVICTED), total.causes.get(CAUSE_WALK_FAILED)),
        (THREE_COUNT, Some(&THREE_COUNT), Some(&1))
    );
    Ok(())
}
