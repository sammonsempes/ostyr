use crate::apply::refuse_setting;
use crate::error::ServeError;
use crate::limits::{
    ACCESS_LOG_FILE, DEBOUNCE_MILLIS, FRONT_COMPARE_FAILED, FRONT_HOLDS, FRONT_RELOAD_SECONDS, FRONT_UNDER_ROUTES, KEY_FILE,
    UNTRUSTED_FRONT_DIRECTORY,
};
use crate::model::{Applied, ApplySettings, FrontIdentity};
use crate::types::TickWaitFn;
use crate::walk::{identities_to, identity_of};
use core_config::error::ConfigError;
use core_config::reload::{current_config, open_engine, reload_from, ReloadEngine, ReloadTrigger};
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use core_config::types::{ConfigState, WatchGuard};
use core_config::watch::{parent_of, watch_directory};
use rustix::fs::{fstat, statat, AtFlags};
use rustix::process::geteuid;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tracing::{debug, error};


/// Device and inode of `front_directory` and of the directory above it, both read on the one judged handle.
pub fn front_identity(front: &Path) -> Result<FrontIdentity, TrustedDirError> {
    let handle = open_trusted_dir(front, geteuid().as_raw())?;
    let own = fstat(&handle)?;
    let above = statat(&handle, "..", AtFlags::empty())?;
    Ok(FrontIdentity {
        own: (own.st_dev, own.st_ino),
        parent: (above.st_dev, above.st_ino),
    })
}


/// The directories whose content the writer of the certificate must never reach, each with the name a refusal gives it.
pub fn guarded_directories(settings: &ApplySettings, settings_file: &Path) -> Vec<(&'static str, PathBuf)> {
    [
        ("routes_file", parent_of(Path::new(&settings.routes_file))),
        ("the settings file", parent_of(settings_file)),
        ("out_dir", PathBuf::from(&settings.out_dir)),
        ("admin_socket", parent_of(Path::new(&settings.admin_socket))),
        ("the bouncer key", parent_of(Path::new(KEY_FILE))),
        ("the access log", parent_of(Path::new(ACCESS_LOG_FILE))),
    ]
    .into_iter()
    .chain(settings.audit_file.iter().map(|audit| ("audit_file", parent_of(Path::new(audit)))))
    .collect()
}


/// `front_directory` is on the path to no guarded directory and does not sit directly in the routes file's, whose watch its writer could ring.
pub fn check_front_apart(front: &FrontIdentity, routes_directory: &Path, guarded: &[(&'static str, PathBuf)]) -> Result<(), ConfigError> {
    guarded.iter().try_for_each(|(name, directory)| {
        let steps = identities_to(directory).map_err(|cause| refuse_setting(format!("{FRONT_COMPARE_FAILED} {name}: {cause}")))?;
        (!steps.contains(&front.own))
            .then_some(())
            .ok_or_else(|| refuse_setting(format!("{FRONT_HOLDS} {name}")))
    })?;
    let routes = identity_of(routes_directory).map_err(|cause| refuse_setting(format!("{FRONT_COMPARE_FAILED} routes_file: {cause}")))?;
    (front.parent != routes)
        .then_some(())
        .ok_or_else(|| refuse_setting(FRONT_UNDER_ROUTES.to_owned()))
}


/// Judges `front_directory` when it is set, at the start and at each load, never in a delivery.
pub fn check_front_directory(settings: &ApplySettings, settings_file: &Path) -> Result<(), ConfigError> {
    settings.front_directory.iter().try_for_each(|front| {
        let identity = front_identity(Path::new(front)).map_err(|cause| refuse_setting(format!("{UNTRUSTED_FRONT_DIRECTORY}: {cause}")))?;
        check_front_apart(
            &identity,
            &parent_of(Path::new(&settings.routes_file)),
            &guarded_directories(settings, settings_file),
        )
    })
}


/// An engine for the watch of `front_directory` whose load only fills the one-place channel: it holds no state, so it never audits.
pub fn ring_engine(rings: SyncSender<()>, engine: &Arc<ReloadEngine<Applied>>) -> Result<ReloadEngine<()>, ConfigError> {
    let audited = Arc::clone(engine);
    let ring = move || {
        let queued = rings.try_send(()).is_ok();
        debug!(queued, "front_directory changed");
        Ok(())
    };
    open_engine(
        Box::new(ring),
        |()| ConfigState::new(),
        Vec::new(),
        Box::new(move |entry| (audited.audit)(entry)),
        engine.context.clone(),
    )
}


/// Held while the reloads of `front_directory` run; dropped before a stop, by a panic too, it says that they ended.
pub struct FrontFollower<'a> {
    pub engine: &'a ReloadEngine<Applied>,
}


impl Drop for FrontFollower<'_> {
    fn drop(&mut self) {
        if !self.engine.stopping.load(Ordering::SeqCst) {
            error!("the certificate in front_directory is no longer followed until a restart");
        }
    }
}


/// One reload per ring, then a wait before the next ring is taken; the first ring, queued before the watch started, has no wait after it.
pub fn run_front_reloads(engine: &ReloadEngine<Applied>, rings: &Receiver<()>, stop: &Receiver<()>, wait: TickWaitFn) {
    let _follower = FrontFollower { engine };
    rings
        .iter()
        .enumerate()
        .take_while(|(index, ())| {
            let outcome = reload_from(engine, ReloadTrigger::Watch);
            debug!(?outcome, "reload for front_directory");
            *index == 0 || wait(stop, Duration::from_secs(FRONT_RELOAD_SECONDS))
        })
        .for_each(drop);
}


/// Watches `front_directory` when it is set: opening the ring engine queues the reload that takes a change made since the first load.
pub fn watch_front(engine: &Arc<ReloadEngine<Applied>>, stop: Receiver<()>, wait: TickWaitFn) -> Result<Option<WatchGuard>, ServeError> {
    let settings = &current_config(engine).settings;
    settings
        .front_directory
        .as_ref()
        .map(|front| {
            let (sender, rings) = sync_channel(1);
            let ringer = Arc::new(ring_engine(sender, engine)?);
            let debounce = Duration::from_millis(DEBOUNCE_MILLIS);
            let guard = watch_directory(ringer, Path::new(front), debounce, Arc::new(AtomicUsize::new(0)))?;
            let reloaded = Arc::clone(engine);
            thread::spawn(move || run_front_reloads(&reloaded, &rings, &stop, wait));
            Ok(guard)
        })
        .transpose()
}
