#![cfg(unix)]


mod common;


use agent_channel::model::{PackageRefusal, FETCH_FRAME_BYTES, MAX_CONCURRENT_FETCHES};
use agent_command::model::MAX_PACKAGE_BYTES;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use event_gateway::model::{Gateway, PackageReason, RefusalCounts, SettingsGuard};
use event_gateway::packages::{
    count_reason, judge_file, judge_size, open_digest, open_package, open_package_stream, package_cap, packages_source, read_chunk, refusal_of,
};
use event_gateway::publish::refusal_counts;
use event_gateway::session::{new_gateway, new_gateway_with_cap};
use event_gateway::settings::{open_settings, open_settings_guarded, open_settings_guarding, settings_state};
use futures_util::StreamExt;
use rustix::fs::{mknodat, openat, renameat, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tempfile::tempdir;


const HANG_GUARD: Duration = Duration::from_secs(60);


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const OTHER_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


const THREE_MIB: usize = 3 * 1_048_576;


const FILL_PERIOD: usize = 251;


const TWO: u64 = 2;


const FIVE: usize = 5;


const THREE: usize = 3;


const REASONS: usize = 11;


const SAFE_MODE: u32 = 0o100644;


const GROUP_WRITABLE_MODE: u32 = 0o100664;


const WORLD_WRITABLE_MODE: u32 = 0o666;


const MOVED_SUFFIX: &str = ".moved";


const OPEN_DIRECTORY_MODE: u32 = 0o770;


const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


const FOREIGN_USER: u32 = 65534;


const ONE_LINK: u32 = 1;


const TWO_LINKS: u32 = 2;


const NO_LINKS: u32 = 0;


const FIFO_MODE: u32 = 0o600;


const SHORT: &[u8] = b"0123456789";


static CONTENT: LazyLock<Vec<u8>> = LazyLock::new(|| (0..THREE_MIB).map(|index| u8::try_from(index % FILL_PERIOD).unwrap_or(0)).collect());


struct Rig {
    dir: tempfile::TempDir,
    store: PathBuf,
    settings: PathBuf,
    gateway: Gateway,
    cap: Arc<AtomicUsize>,
}


fn context(path: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
        module: "event-gateway".to_owned(),
        target: path.display().to_string(),
        origin: "test".to_owned(),
    }
}


fn rig_with(extra: &str) -> Result<Rig, Box<dyn std::error::Error + Send + Sync>> {
    let dir = tempdir()?;
    let store = dir.path().join("store");
    fs::create_dir(&store)?;
    fs::set_permissions(&store, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    let settings = dir.path().join("gateway.yaml");
    fs::write(&settings, format!("packages_dir: {}\n{extra}", store.display()))?;
    let log = genesis_log(io::sink());
    let cap = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(open_settings_guarded(
        settings.clone(),
        Box::new(move |entry| append(&log, entry)),
        context(&settings),
        SettingsGuard {
            reserved: vec![dir.path().join("commands")],
            package_cap: Arc::clone(&cap),
            ..SettingsGuard::default()
        },
    )?);
    let gateway = new_gateway_with_cap(engine, Arc::clone(&cap));
    Ok(Rig {
        dir,
        store,
        settings,
        gateway,
        cap,
    })
}


fn rig() -> Result<Rig, Box<dyn std::error::Error + Send + Sync>> {
    rig_with("")
}


fn counts(rig: &Rig) -> RefusalCounts {
    refusal_counts(&rig.gateway.refusals)
}


fn refused(rig: &Rig, digest: &str) -> Result<PackageRefusal, Box<dyn std::error::Error + Send + Sync>> {
    match open_package_stream(&rig.gateway, digest) {
        Err(refusal) => Ok(refusal),
        Ok(_) => Err("the fetch was served".into()),
    }
}


async fn collected(rig: &Rig, digest: &str) -> Result<Vec<io::Result<Vec<u8>>>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = open_package_stream(&rig.gateway, digest).map_err(|refusal| format!("{refusal:?}"))?;
    Ok(tokio::time::timeout(HANG_GUARD, stream.collect::<Vec<_>>()).await?)
}


#[tokio::test]
async fn a_present_file_streams_exactly_its_bytes_in_bounded_chunks() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), &*CONTENT)?;
    let chunks = collected(&rig, DIGEST).await?.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert!(chunks.iter().all(|chunk| !chunk.is_empty() && chunk.len() <= FETCH_FRAME_BYTES));
    assert_eq!(chunks.concat(), *CONTENT);
    let seen = counts(&rig);
    assert_eq!((seen.packages_served, seen.packages_bytes), (1, THREE_MIB as u64));
    Ok(())
}


#[tokio::test]
async fn the_production_source_serves_through_the_boxed_closure() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), b"abc")?;
    let source = packages_source(Arc::new(rig.gateway));
    let stream = source(DIGEST).map_err(|refusal| format!("{refusal:?}"))?;
    let chunks: Vec<_> = tokio::time::timeout(HANG_GUARD, stream.collect::<Vec<_>>()).await?;
    assert_eq!(chunks.into_iter().collect::<Result<Vec<_>, _>>()?, vec![b"abc".to_vec()]);
    assert!(source(OTHER_DIGEST).is_err());
    Ok(())
}


#[test]
fn an_absent_file_is_not_found_and_counted() -> TestResult {
    let rig = rig()?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_missing, 1);
    Ok(())
}


#[test]
fn an_unset_directory_is_not_found_and_counted_and_the_default_cap_is_the_channels() -> TestResult {
    let dir = tempdir()?;
    let settings = dir.path().join("gateway.yaml");
    fs::write(&settings, "{}\n")?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        settings.clone(),
        Box::new(move |entry| append(&log, entry)),
        context(&settings),
    )?);
    let gateway = new_gateway(engine);
    assert!(matches!(open_package_stream(&gateway, DIGEST), Err(PackageRefusal::NotFound)));
    assert_eq!(refusal_counts(&gateway.refusals).packages_refused_unset, 1);
    assert_eq!(gateway.package_cap.load(Ordering::SeqCst), MAX_CONCURRENT_FETCHES);
    Ok(())
}


#[test]
fn a_symlink_to_a_file_outside_is_refused_and_never_followed() -> TestResult {
    let rig = rig()?;
    let outside = rig.dir.path().join("outside");
    fs::write(&outside, b"secret")?;
    symlink(&outside, rig.store.join(DIGEST))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_symlink, 1);
    Ok(())
}


#[test]
fn a_hard_link_to_a_file_outside_the_store_is_refused_and_counted() -> TestResult {
    let rig = rig()?;
    let outside = rig.dir.path().join("outside");
    fs::write(&outside, b"FAR-BYTES")?;
    fs::hard_link(&outside, rig.store.join(DIGEST))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_link, 1);
    assert_eq!(counts(&rig).packages_served, 0);
    Ok(())
}


#[test]
fn a_hard_link_between_two_digests_in_the_store_is_refused_for_both() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), b"abc")?;
    fs::hard_link(rig.store.join(DIGEST), rig.store.join(OTHER_DIGEST))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(refused(&rig, OTHER_DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_link, u64::from(TWO_LINKS));
    Ok(())
}


#[test]
fn a_file_owned_by_another_user_is_refused_and_counted() -> TestResult {
    let rig = rig()?;
    let path = rig.store.join(DIGEST);
    fs::write(&path, b"abc")?;
    chown(&path, Some(FOREIGN_USER), None)?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_owner, 1);
    Ok(())
}


#[test]
fn a_package_writable_by_group_or_other_is_refused_and_counted() -> TestResult {
    let rig = rig()?;
    let path = rig.store.join(DIGEST);
    fs::write(&path, b"abc")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(WORLD_WRITABLE_MODE))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_mode, 1);
    assert_eq!(judge_file(ONE_LINK, 0, 0, GROUP_WRITABLE_MODE), Err(PackageReason::Mode));
    assert_eq!(judge_file(ONE_LINK, 0, 0, SAFE_MODE), Ok(()));
    Ok(())
}


#[test]
fn the_file_judge_names_the_link_before_the_owner() -> TestResult {
    assert_eq!(judge_file(ONE_LINK, 0, FOREIGN_USER, SAFE_MODE), Ok(()));
    assert_eq!(judge_file(ONE_LINK, FOREIGN_USER, FOREIGN_USER, SAFE_MODE), Ok(()));
    assert_eq!(judge_file(TWO_LINKS, 0, 0, SAFE_MODE), Err(PackageReason::Link));
    assert_eq!(judge_file(NO_LINKS, 0, 0, SAFE_MODE), Err(PackageReason::Link));
    assert_eq!(judge_file(ONE_LINK, FOREIGN_USER, 0, SAFE_MODE), Err(PackageReason::Owner));
    assert_eq!(judge_file(TWO_LINKS, FOREIGN_USER, 0, SAFE_MODE), Err(PackageReason::Link));
    Ok(())
}


#[test]
fn a_directory_with_the_digest_name_is_never_listed() -> TestResult {
    let rig = rig()?;
    fs::create_dir(rig.store.join(DIGEST))?;
    fs::write(rig.store.join(DIGEST).join("inner"), b"listed")?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    assert_eq!(counts(&rig).packages_refused_not_regular, 1);
    Ok(())
}


#[test]
fn a_fifo_is_refused_without_blocking_the_open() -> TestResult {
    let rig = rig()?;
    mknodat(CWD, rig.store.join(DIGEST), FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    let (sender, receiver) = channel();
    let path = rig.store.clone();
    std::thread::spawn(move || sender.send(open_package(Some(&path), DIGEST, open_digest).map(|_| ())));
    let outcome = receiver.recv_timeout(HANG_GUARD)?;
    assert_eq!(outcome, Err(PackageReason::NotRegular));
    Ok(())
}


#[test]
fn an_empty_and_an_oversized_sparse_file_are_refused_by_size() -> TestResult {
    let rig = rig()?;
    File::create(rig.store.join(DIGEST))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    let sparse = OpenOptions::new().write(true).create(true).truncate(true).open(rig.store.join(DIGEST))?;
    sparse.set_len(MAX_PACKAGE_BYTES + 1)?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::NotFound);
    sparse.set_len(MAX_PACKAGE_BYTES)?;
    assert!(open_package_stream(&rig.gateway, DIGEST).is_ok());
    assert_eq!(counts(&rig).packages_refused_size, TWO);
    Ok(())
}


#[test]
fn the_size_bound_is_one_to_the_package_maximum() -> TestResult {
    let maximum = i64::try_from(MAX_PACKAGE_BYTES)?;
    assert_eq!(judge_size(-1), Err(PackageReason::Size));
    assert_eq!(judge_size(0), Err(PackageReason::Size));
    assert_eq!(judge_size(1), Ok(1));
    assert_eq!(judge_size(maximum), Ok(MAX_PACKAGE_BYTES));
    assert_eq!(judge_size(maximum + 1), Err(PackageReason::Size));
    Ok(())
}


#[test]
fn a_name_that_is_not_a_lowercase_digest_never_reaches_the_filesystem() -> TestResult {
    let rig = rig()?;
    fs::write(rig.dir.path().join("outside"), b"secret")?;
    let upper = DIGEST.to_uppercase();
    let long = format!("{DIGEST}0");
    let names = ["../outside", upper.as_str(), long.as_str(), "", "store/../outside"];
    for name in names {
        if !name.is_empty() && !name.contains('/') {
            fs::write(rig.store.join(name), b"present")?;
        }
        assert_eq!(refused(&rig, name)?, PackageRefusal::NotFound, "{name:?}");
    }
    assert_eq!(counts(&rig).packages_refused_name, names.len() as u64);
    Ok(())
}


#[test]
fn an_untrusted_or_missing_directory_is_unavailable_and_counted() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), b"abc")?;
    fs::set_permissions(&rig.store, fs::Permissions::from_mode(OPEN_DIRECTORY_MODE))?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::Unavailable);
    fs::remove_dir_all(&rig.store)?;
    assert_eq!(refused(&rig, DIGEST)?, PackageRefusal::Unavailable);
    assert_eq!(counts(&rig).packages_refused_directory, TWO);
    Ok(())
}


#[test]
fn every_reason_maps_to_one_refusal_and_one_counter() -> TestResult {
    let cases = [
        (PackageReason::Name, PackageRefusal::NotFound),
        (PackageReason::Unset, PackageRefusal::NotFound),
        (PackageReason::Missing, PackageRefusal::NotFound),
        (PackageReason::Symlink, PackageRefusal::NotFound),
        (PackageReason::NotRegular, PackageRefusal::NotFound),
        (PackageReason::Size, PackageRefusal::NotFound),
        (PackageReason::Link, PackageRefusal::NotFound),
        (PackageReason::Owner, PackageRefusal::NotFound),
        (PackageReason::Mode, PackageRefusal::NotFound),
        (PackageReason::Directory, PackageRefusal::Unavailable),
        (PackageReason::Unavailable, PackageRefusal::Unavailable),
    ];
    let refusals = event_gateway::model::Refusals::default();
    for (reason, refusal) in cases {
        assert_eq!(refusal_of(reason), refusal);
        count_reason(&refusals, reason);
    }
    let seen = refusal_counts(&refusals);
    assert_eq!(
        [
            seen.packages_refused_name,
            seen.packages_refused_unset,
            seen.packages_refused_missing,
            seen.packages_refused_symlink,
            seen.packages_refused_not_regular,
            seen.packages_refused_size,
            seen.packages_refused_link,
            seen.packages_refused_owner,
            seen.packages_refused_mode,
            seen.packages_refused_directory,
            seen.packages_refused_unavailable,
        ],
        [1; REASONS]
    );
    Ok(())
}


#[test]
fn an_errno_is_a_reason_and_a_transient_one_is_unavailable() -> TestResult {
    assert_eq!(PackageReason::from(Errno::NOENT), PackageReason::Missing);
    assert_eq!(PackageReason::from(Errno::LOOP), PackageReason::Symlink);
    assert_eq!(PackageReason::from(Errno::MFILE), PackageReason::Unavailable);
    assert_eq!(PackageReason::from(Errno::IO), PackageReason::Unavailable);
    Ok(())
}


#[test]
fn the_file_is_judged_and_read_through_one_handle_whatever_happens_to_its_name() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), SHORT)?;
    let package = open_package(Some(&rig.store), DIGEST, open_digest).map_err(|reason| format!("{reason:?}"))?;
    let outside = rig.dir.path().join("outside");
    fs::write(&outside, b"swapped-in!")?;
    fs::remove_file(rig.store.join(DIGEST))?;
    symlink(&outside, rig.store.join(DIGEST))?;
    assert_eq!(read_chunk(&package.file, package.size)?, SHORT.to_vec());
    Ok(())
}


#[tokio::test]
async fn a_file_that_shrinks_after_the_check_ends_the_stream_with_an_error() -> TestResult {
    let rig = rig()?;
    fs::write(rig.store.join(DIGEST), SHORT)?;
    let stream = open_package_stream(&rig.gateway, DIGEST).map_err(|refusal| format!("{refusal:?}"))?;
    OpenOptions::new().write(true).open(rig.store.join(DIGEST))?.set_len(0)?;
    let items = tokio::time::timeout(HANG_GUARD, stream.collect::<Vec<_>>()).await?;
    assert_eq!(items.len(), 1);
    assert!(matches!(items.first(), Some(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof));
    assert_eq!(counts(&rig).packages_bytes, 0);
    Ok(())
}


#[test]
fn the_cap_closure_reads_the_cell_the_reload_writes() -> TestResult {
    let rig = rig()?;
    let guard = SettingsGuard {
        package_cap: Arc::clone(&rig.cap),
        ..SettingsGuard::default()
    };
    let closure = package_cap(&guard);
    assert_eq!(closure(), MAX_CONCURRENT_FETCHES);
    rig.cap.store(FIVE, Ordering::SeqCst);
    assert_eq!(closure(), FIVE);
    fs::write(
        &rig.settings,
        format!("packages_dir: {}\nmax_package_fetches: {THREE}\n", rig.store.display()),
    )?;
    assert!(matches!(reload(&engine_of(&rig)), ReloadOutcome::Applied { .. }));
    assert_eq!(rig.cap.load(Ordering::SeqCst), THREE);
    assert_eq!(closure(), THREE);
    Ok(())
}


fn engine_of(rig: &Rig) -> Arc<core_config::reload::ReloadEngine<event_gateway::model::GatewaySettings>> {
    Arc::clone(&rig.gateway.settings)
}


#[test]
fn a_reload_into_a_reserved_path_or_a_bad_cap_is_refused_and_the_old_settings_stay() -> TestResult {
    let rig = rig()?;
    let engine = engine_of(&rig);
    let below = rig.dir.path().join("commands").join("packages");
    for text in [
        format!("packages_dir: {}\n", rig.dir.path().join("commands").display()),
        format!("packages_dir: {}\n", below.display()),
        "packages_dir: relative/store\n".to_owned(),
        format!("packages_dir: {}\nmax_package_fetches: 0\n", rig.store.display()),
    ] {
        fs::write(&rig.settings, &text)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{text}");
    }
    assert_eq!(
        event_gateway::session::settings_of(&rig.gateway).packages_dir.as_deref(),
        Some(rig.store.as_path())
    );
    Ok(())
}


#[test]
fn the_first_settings_are_checked_against_the_reserved_paths_too() -> TestResult {
    let dir = tempdir()?;
    let settings = dir.path().join("gateway.yaml");
    let heartbeat = dir.path().join("hb");
    let audit = dir.path().join("audit.log");
    for reserved in [heartbeat.clone(), audit.clone()] {
        fs::write(&settings, format!("packages_dir: {}\n", reserved.join("inner").display()))?;
        let log = genesis_log(io::sink());
        let guard = SettingsGuard {
            heartbeat: Some(heartbeat.clone()),
            reserved: vec![heartbeat.clone(), audit.clone()],
            ..SettingsGuard::default()
        };
        let opened = open_settings_guarded(settings.clone(), Box::new(move |entry| append(&log, entry)), context(&settings), guard);
        assert!(opened.is_err(), "{reserved:?}");
    }
    fs::write(&settings, "packages_dir: relative\n")?;
    let log = genesis_log(io::sink());
    assert!(open_settings_guarding(settings.clone(), Box::new(move |entry| append(&log, entry)), context(&settings), None).is_err());
    Ok(())
}


#[test]
fn the_settings_state_names_the_directory_and_the_cap() -> TestResult {
    let rig = rig()?;
    let state = settings_state(&event_gateway::session::settings_of(&rig.gateway));
    assert_eq!(state.get("packages_dir"), Some(&rig.store.display().to_string()));
    assert_eq!(state.get("max_package_fetches"), Some(&MAX_CONCURRENT_FETCHES.to_string()));
    Ok(())
}


const ALT_SUFFIX: &str = ".alt";


fn open_alternate(dir: &OwnedFd, digest: &str) -> Result<OwnedFd, Errno> {
    let name = format!("{digest}{ALT_SUFFIX}");
    let opened = openat(dir, &name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    renameat(dir, &name, dir, format!("{name}{MOVED_SUFFIX}"))?;
    Ok(opened)
}


#[test]
fn one_fetch_opens_once_through_the_injected_open_and_streams_that_handle() -> TestResult {
    let rig = rig()?;
    mknodat(CWD, rig.store.join(DIGEST), FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    fs::write(rig.store.join(format!("{DIGEST}{ALT_SUFFIX}")), SHORT)?;
    let (sender, receiver) = channel();
    let path = rig.store.clone();
    std::thread::spawn(move || {
        sender.send(open_package(Some(&path), DIGEST, open_alternate).map(|package| (package.size, read_chunk(&package.file, package.size))))
    });
    let (size, chunk) = receiver.recv_timeout(HANG_GUARD)?.map_err(|reason| format!("{reason:?}"))?;
    assert_eq!(size, SHORT.len() as u64);
    assert_eq!(chunk?, SHORT.to_vec());
    Ok(())
}
