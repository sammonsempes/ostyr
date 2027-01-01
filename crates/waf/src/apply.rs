use crate::admin::{id_status, open_admin_directory, AdminDirectory};
use crate::cadir::{ca_root_path, directory_text_ok, write_ca_root};
use crate::cli::place_ca_root;
use crate::error::{DeliverError, OpenError, WafError};
use crate::front_directory::check_front_directory;
use crate::limits::{
    ADMIN_LISTEN_PREFIX, APPLIED_RESULT, APPLY_SECTION, CADDY_PROGRAM, DEADLINE_STATE_KEY, EPOCH_STATE_KEY, FILE_LABEL, FINAL_NAME,
    FRONT_KEY_POINTER, ID_HEX_CHARS, ID_PREFIX, LATE_PARAMETER, MAX_DEADLINE_SECONDS, MAX_DIRECTORY_SCAN, MAX_FILE_BYTES, MAX_JSON_BYTES,
    MAX_OPEN_HOSTS, MAX_RECHECK_SECONDS, MAX_REFUSED_HOSTS, MAX_REFUSED_LISTED, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS, MIN_DEADLINE_SECONDS,
    MIN_RECHECK_SECONDS, OPEN_HOSTS_NOT_SET, OPEN_HOSTS_STATE_KEY, RECHECK_STATE_KEY, REFUSED_HOSTS_STATE_KEY, REFUSED_RESULT, REFUSED_STATE_KEY,
    RELOAD_STEP, RESULT_PARAMETER, RETIRED_PROGRAM_SETTING, ROUTES_STATE_KEY, SETTINGS_LABEL, STAGE_MODE, STAGE_PREFIX, STAGE_SUFFIX, START_DIFF,
    STATUS_OK, TEMP_PREFIX, TEMP_SUFFIX, UNTRUSTED_PROGRAM, UNTRUSTED_ROUTES, UNTRUSTED_ROUTES_FILE, UNTRUSTED_SETTINGS, UNTRUSTED_SETTINGS_FILE,
    VALIDATE_STEP,
};
use crate::model::{Applied, ApplySettings, Budget, CommandStatus, Delivery, HostRules, Placement, Rendered};
use crate::render::{admin_section, render_text_placed};
use crate::serve::error_line;
use crate::tls::system_now;
use crate::types::{AuditProbeFn, DirectoryIdentityFn, RunnerFn};
use crate::validate::check_host;
use core_audit::error::AuditError;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{current_config, open_engine, reload_entry, ReloadContext, ReloadEngine, Subscriber};
use core_config::trusted_dir::open_trusted_dir;
use core_config::trusted_file::{read_trusted_in, utf8_text, TrustedFileError, NO_FILE_NAME};
use core_config::trusted_program::open_trusted_program;
use core_config::types::{ConfigState, SharedAuditFn};
use core_config::watch::parent_of;
use data_encoding::HEXLOWER;
use rustix::fs::{fstat, fsync, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{geteuid, getpid};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, error};


/// A problem with a watched file; the text names the field, never its value.
pub fn refuse_file(file: &str, reason: String) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.to_owned(),
        reason,
    }
}


/// A settings problem; the text names the field, never its value.
pub fn refuse_setting(reason: String) -> ConfigError {
    refuse_file(SETTINGS_LABEL, reason)
}


/// A plain absolute path: the directory grammar plus an ASCII allowlist, so nothing can carry a separator, a space or a `|`.
pub fn path_text_ok(text: &str) -> bool {
    directory_text_ok(text)
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._/-".contains(character))
}


/// The names of the list `setting` lowercased; a bad name or one past `max` refuses the settings by its index, never its text.
pub fn check_host_list(setting: &str, names: &[String], max: usize) -> Result<Vec<String>, ConfigError> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            if index >= max {
                Err(refuse_setting(format!("{setting}[{index}] is past the limit of {max} names")))
            } else {
                check_host(name).map_err(|_| refuse_setting(format!("{setting}[{index}] is not a host name")))
            }
        })
        .collect()
}


/// Every path setting is a plain absolute path, the deadline is in range and both host lists hold lowercased names.
pub fn check_settings(settings: ApplySettings) -> Result<ApplySettings, ConfigError> {
    (!settings.retired_caddy_program)
        .then_some(())
        .ok_or_else(|| refuse_setting(RETIRED_PROGRAM_SETTING.to_owned()))?;
    let paths = [
        ("routes_file", &settings.routes_file),
        ("out_dir", &settings.out_dir),
        ("admin_socket", &settings.admin_socket),
    ];
    paths.iter().try_for_each(|(name, value)| {
        path_text_ok(value)
            .then_some(())
            .ok_or_else(|| refuse_setting(format!("{name} is not a plain absolute path")))
    })?;
    settings.audit_file.iter().try_for_each(|value| {
        path_text_ok(value)
            .then_some(())
            .ok_or_else(|| refuse_setting("audit_file is not a plain absolute path".to_owned()))
    })?;
    settings.front_directory.iter().try_for_each(|value| {
        path_text_ok(value)
            .then_some(())
            .ok_or_else(|| refuse_setting("front_directory is not a plain absolute path".to_owned()))
    })?;
    (MIN_DEADLINE_SECONDS..=MAX_DEADLINE_SECONDS)
        .contains(&settings.deadline_seconds)
        .then_some(())
        .ok_or_else(|| refuse_setting(format!("deadline_seconds is outside {MIN_DEADLINE_SECONDS} to {MAX_DEADLINE_SECONDS}")))?;
    (MIN_RECHECK_SECONDS..=MAX_RECHECK_SECONDS)
        .contains(&settings.recheck_seconds)
        .then_some(())
        .ok_or_else(|| refuse_setting(format!("recheck_seconds is outside {MIN_RECHECK_SECONDS} to {MAX_RECHECK_SECONDS}")))?;
    let refused_hosts = check_host_list("refused_hosts", &settings.refused_hosts, MAX_REFUSED_HOSTS)?;
    let open_hosts = settings
        .open_hosts
        .as_deref()
        .map(|names| check_host_list("open_hosts", names, MAX_OPEN_HOSTS))
        .transpose()?;
    Ok(ApplySettings {
        refused_hosts,
        open_hosts,
        ..settings
    })
}


/// The file's text: directory by `open_trusted_dir` (owned by the service user), then the shared file read on one handle.
pub fn read_trusted_text(path: &Path, file: &str, directory_refusal: &str, file_refusal: &str, max_bytes: u64) -> Result<String, ConfigError> {
    read_trusted_text_as(path, file, directory_refusal, file_refusal, max_bytes, geteuid().as_raw())
}


/// `read_trusted_text` for an explicit service user, the owner the file's directory must have.
pub fn read_trusted_text_as(
    path: &Path,
    file: &str,
    directory_refusal: &str,
    file_refusal: &str,
    max_bytes: u64,
    service_user: u32,
) -> Result<String, ConfigError> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name())
        .ok_or_else(|| refuse_file(file, format!("{directory_refusal}: {NO_FILE_NAME}")))?;
    let directory = open_trusted_dir(parent, service_user).map_err(|inner| refuse_file(file, format!("{directory_refusal}: {inner}")))?;
    read_trusted_in(&directory, name, max_bytes)
        .and_then(utf8_text)
        .map_err(|failure| match failure {
            TrustedFileError::TooLarge => ConfigError::TooLarge {
                file: path.display().to_string(),
                max: max_bytes,
            },
            TrustedFileError::NotUtf8 { valid_up_to } => ConfigError::NotUtf8 {
                file: path.display().to_string(),
                valid_up_to,
            },
            other => refuse_file(file, format!("{file_refusal}: {other}")),
        })
}


/// The settings file read through its judged directory and parsed from those bytes.
pub fn load_trusted_settings_file(path: &Path) -> Result<ApplySettings, ConfigError> {
    let text = read_trusted_text(path, SETTINGS_LABEL, UNTRUSTED_SETTINGS, UNTRUSTED_SETTINGS_FILE, MAX_FILE_BYTES)?;
    check_settings(parse_document::<ApplySettings>(&text, &path.display().to_string())?)
}


/// The routes file read through its judged directory, then rendered from those bytes; the front pair sits in `front` when given, `hosts` is what the settings decide.
pub fn load_trusted_routes(path: &Path, front: Option<&Path>, hosts: HostRules) -> Result<Rendered, ConfigError> {
    let text = read_trusted_text(path, FILE_LABEL, UNTRUSTED_ROUTES, UNTRUSTED_ROUTES_FILE, MAX_FILE_BYTES)?;
    let budget = Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    };
    let placement = Placement {
        routes: path.parent(),
        front,
    };
    render_text_placed(&text, &budget, system_now, placement, hosts).map_err(config_error)
}


/// The Caddy program opened by the shared trusted program check (every directory above it and the file judged on handles, no symlink).
pub fn judge_program(program: &Path) -> Result<OwnedFd, ConfigError> {
    open_trusted_program(program, geteuid().as_raw()).map_err(|failure| refuse_setting(format!("{UNTRUSTED_PROGRAM}: {failure}")))
}


/// The settings file judged and read at start and on every reload, then the Caddy program judged.
pub fn load_trusted_settings(path: &Path, program: &Path) -> Result<ApplySettings, ConfigError> {
    let settings = load_trusted_settings_file(path)?;
    judge_program(program)?;
    Ok(settings)
}


/// A render error as a reload refusal: a parse error keeps its position, anything else its fixed text.
pub fn config_error(failure: WafError) -> ConfigError {
    match failure {
        WafError::Config(inner) => inner,
        WafError::CaRoot(ref inner) | WafError::FrontCertificate(ref inner) => ConfigError::WatchedFile {
            file: FILE_LABEL.to_owned(),
            reason: format!("{failure}: {inner}"),
        },
        pair @ WafError::FrontPair(_) => ConfigError::WatchedFile {
            file: FILE_LABEL.to_owned(),
            reason: error_line(&pair),
        },
        other => ConfigError::WatchedFile {
            file: FILE_LABEL.to_owned(),
            reason: other.to_string(),
        },
    }
}


/// A start-only setting (`routes_file`, `out_dir`, `admin_socket`, `audit_file`, `front_directory`, `crowdsec_instance`) that differs from the running one is refused, never half applied.
pub fn check_start_only(running: &ApplySettings, loaded: &ApplySettings) -> Result<(), ConfigError> {
    let fields = [
        ("routes_file", running.routes_file == loaded.routes_file),
        ("out_dir", running.out_dir == loaded.out_dir),
        ("admin_socket", running.admin_socket == loaded.admin_socket),
        ("audit_file", running.audit_file == loaded.audit_file),
        ("front_directory", running.front_directory == loaded.front_directory),
        ("crowdsec_instance", running.crowdsec_instance == loaded.crowdsec_instance),
    ];
    fields.iter().try_for_each(|(name, same)| {
        same.then_some(())
            .ok_or_else(|| refuse_setting(format!("{name} cannot change while running, restart ostyr-waf")))
    })
}


/// The object id Caddy indexes: a prefix and the first hex characters of the SHA-256 of the JSON without the id.
pub fn config_id(json_without_id: &str) -> String {
    let digest = HEXLOWER.encode(&Sha256::digest(json_without_id.as_bytes()));
    let kept: String = digest.chars().take(ID_HEX_CHARS).collect();
    format!("{ID_PREFIX}{kept}")
}


/// The current settings file, checked against the running start-only values, `front_directory` judged, then the routes rendered under it.
pub fn load_applied(running: &ApplySettings, (settings_file, program): (&Path, &Path), epoch: &AtomicU64) -> Result<Applied, ConfigError> {
    let loaded = load_trusted_settings(settings_file, program)?;
    check_start_only(running, &loaded)?;
    check_front_directory(&loaded, settings_file)?;
    render_applied_capped(&loaded, program, epoch.load(Ordering::SeqCst), MAX_JSON_BYTES)
}


/// Reads and renders the routes file; the JSON gets the Unix-socket admin endpoint with its object id and the CA root path of `out_dir`.
pub fn render_applied(settings: &ApplySettings, program: &Path, epoch: u64) -> Result<Applied, ConfigError> {
    render_applied_capped(settings, program, epoch, MAX_JSON_BYTES)
}


/// `render_applied` that refuses a configuration whose JSON exceeds `max_json_bytes`.
pub fn render_applied_capped(settings: &ApplySettings, program: &Path, epoch: u64, max_json_bytes: usize) -> Result<Applied, ConfigError> {
    let front = settings.front_directory.as_deref().map(Path::new);
    let hosts = HostRules {
        refused: &settings.refused_hosts,
        open: settings.open_hosts.as_deref(),
        crowdsec: settings.crowdsec_instance,
    };
    let mut rendered = load_trusted_routes(Path::new(&settings.routes_file), front, hosts)?;
    let root_path = rendered
        .ca_root
        .as_ref()
        .map(|root| ca_root_path(Path::new(&settings.out_dir), root))
        .transpose()
        .map_err(config_error)?;
    place_ca_root(&mut rendered.config, root_path.as_deref());
    rendered.config.admin = Some(admin_section(format!("{ADMIN_LISTEN_PREFIX}{}", settings.admin_socket), None));
    let plain = serde_json::to_string_pretty(&rendered.config)
        .map_err(WafError::from)
        .map_err(config_error)?;
    let id = config_id(&plain);
    rendered.config.admin = Some(admin_section(format!("{ADMIN_LISTEN_PREFIX}{}", settings.admin_socket), Some(id.clone())));
    let json = serde_json::to_string_pretty(&rendered.config)
        .map_err(WafError::from)
        .map_err(config_error)?;
    let bytes = json.len();
    if bytes > max_json_bytes {
        Err(config_error(WafError::OutputTooLarge { bytes, max: max_json_bytes }))
    } else {
        Ok(Applied {
            id,
            epoch,
            settings: settings.clone(),
            program: program.to_path_buf(),
            json,
            ca_root: rendered.ca_root,
            front_key: rendered.front_key,
            refused: rendered.refused,
        })
    }
}


/// The refused routes as audited text: the count, then at most `MAX_REFUSED_LISTED` indexes and a visible cut.
pub fn refused_text(applied: &Applied) -> String {
    let count = applied.refused.len();
    let listed: Vec<String> = applied
        .refused
        .iter()
        .take(MAX_REFUSED_LISTED)
        .map(|refusal| refusal.index.to_string())
        .collect();
    let omitted = count.saturating_sub(MAX_REFUSED_LISTED);
    let cut = if omitted == 0 {
        String::new()
    } else {
        format!(" [{omitted} more omitted]")
    };
    format!("{count} refused: {}{cut}", listed.join(","))
}


/// The open list as audited text; an absent list, which lets every site be open, never reads as an empty one.
pub fn open_hosts_text(names: Option<&[String]>) -> String {
    names.map_or_else(|| OPEN_HOSTS_NOT_SET.to_owned(), |list| list.join(","))
}


pub fn applied_state(applied: &Applied) -> ConfigState {
    ConfigState::from([
        (ROUTES_STATE_KEY.to_owned(), applied.json.clone()),
        (REFUSED_STATE_KEY.to_owned(), refused_text(applied)),
        (EPOCH_STATE_KEY.to_owned(), applied.epoch.to_string()),
        (DEADLINE_STATE_KEY.to_owned(), applied.settings.deadline_seconds.to_string()),
        (RECHECK_STATE_KEY.to_owned(), applied.settings.recheck_seconds.to_string()),
        (REFUSED_HOSTS_STATE_KEY.to_owned(), applied.settings.refused_hosts.join(",")),
        (OPEN_HOSTS_STATE_KEY.to_owned(), open_hosts_text(applied.settings.open_hosts.as_deref())),
    ])
}


/// The rendered file name must be free or a regular file: a symlink, FIFO or directory there is refused before anything is written.
pub fn check_target(directory: &OwnedFd) -> Result<(), DeliverError> {
    let acceptable = statat(directory, FINAL_NAME, AtFlags::SYMLINK_NOFOLLOW).map_or_else(
        |errno| errno == Errno::NOENT,
        |stat| FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
    );
    acceptable.then_some(()).ok_or(DeliverError::BadTarget)
}


/// The audit sink's own handle must be none of the names this delivery creates or replaces (device and inode, no symlink followed) and have one link.
pub fn check_sink_apart(directory: &OwnedFd, names: &[String], probe: &AuditProbeFn) -> Result<(), DeliverError> {
    let (device, inode, links) = probe().map_err(DeliverError::AuditSink)?;
    (links == 1).then_some(()).ok_or(DeliverError::AuditSinkLinked)?;
    names
        .iter()
        .try_for_each(|name| match statat(directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if (stat.st_dev, stat.st_ino) == (device, inode) => Err(DeliverError::AuditSinkClash),
            Ok(_) => Ok(()),
            Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(DeliverError::from(errno)),
        })
}


/// Unlinks a stale staged name through the held directory; a missing name is fine.
pub fn clear_stale(directory: &OwnedFd, name: &str) -> Result<(), DeliverError> {
    unlinkat(directory, name, AtFlags::empty()).or_else(|errno| if errno == Errno::NOENT { Ok(()) } else { Err(errno) })?;
    Ok(())
}


/// Writes the staged file through the directory handle after clearing a stale name.
pub fn stage_file(directory: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), DeliverError> {
    stage_file_after(directory, name, bytes, clear_stale)
}


/// `stage_file` with the clearing injected: the file is created `O_EXCL|O_NOFOLLOW`, so an existing name or a link is never opened or truncated.
pub fn stage_file_after(
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
    clear: fn(&OwnedFd, &str) -> Result<(), DeliverError>,
) -> Result<(), DeliverError> {
    clear(directory, name)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let created = openat(directory, name, flags, Mode::from_raw_mode(STAGE_MODE))?;
    let mut file = File::from(created);
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(DeliverError::Write)
}


/// Renames the staged file over the final name and syncs the directory.
pub fn publish(directory: &OwnedFd, name: &str) -> Result<(), DeliverError> {
    renameat(directory, name, directory, FINAL_NAME)
        .and_then(|()| fsync(directory))
        .map_err(|errno| DeliverError::Publish(errno.into()))
}


/// True for `.apply-<pid>.json`, the exact name of a staged file left by an earlier process.
pub fn is_stage_name(name: &str) -> bool {
    name.strip_prefix(STAGE_PREFIX)
        .and_then(|rest| rest.strip_suffix(STAGE_SUFFIX))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
}


/// The names of the staged files an earlier SIGKILLed process left in the held directory; any other name is not listed.
pub fn stale_stage_names(directory: &OwnedFd) -> Result<Vec<String>, Errno> {
    stale_stage_names_capped(directory, MAX_DIRECTORY_SCAN)
}


/// `stale_stage_names` that refuses a directory with more than `max_entries` entries instead of listing it.
pub fn stale_stage_names_capped(directory: &OwnedFd, max_entries: usize) -> Result<Vec<String>, Errno> {
    Dir::read_from(directory)?
        .take(max_entries.saturating_add(1))
        .enumerate()
        .try_fold(Vec::new(), |mut names, (index, entry)| {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if index >= max_entries {
                Err(Errno::TOOBIG)
            } else {
                if is_stage_name(&name) {
                    names.push(name);
                }
                Ok(names)
            }
        })
}


/// Removes the named files through the held directory.
pub fn remove_names(directory: &OwnedFd, names: &[String]) -> Result<(), Errno> {
    names.iter().try_for_each(|name| unlinkat(directory, name.as_str(), AtFlags::empty()))
}


/// Removes the staged file; a failure is logged, never silent.
pub fn discard(directory: &OwnedFd, name: &str) {
    unlinkat(directory, name, AtFlags::empty()).unwrap_or_else(|errno| error!(%errno, "cannot remove the staged file"));
}


/// One Caddy command; only the exit status class is kept.
pub fn run_step(
    settings: &ApplySettings,
    (runner, handle, program): (RunnerFn, &OwnedFd, &Path),
    step: &'static str,
    arguments: &[String],
) -> Result<(), DeliverError> {
    let deadline = Duration::from_secs(settings.deadline_seconds);
    let status = runner(handle, program, arguments, deadline).map_err(|source| DeliverError::Spawn { step, source })?;
    match status {
        CommandStatus::Success => Ok(()),
        CommandStatus::Failed(code) => Err(DeliverError::Failed { step, code }),
        CommandStatus::Refused => Err(DeliverError::ProgramChanged { step }),
        CommandStatus::TimedOut => Err(DeliverError::TimedOut {
            step,
            seconds: settings.deadline_seconds,
        }),
    }
}


/// Asks the daemon whether it holds the object id of this configuration: 200 means a killed or failed `reload` client still got it applied.
pub fn confirm_late(settings: &ApplySettings, admin: &AdminDirectory, id: &str) -> Result<Delivery, DeliverError> {
    let answer = id_status(admin, id, Duration::from_secs(settings.deadline_seconds));
    match answer {
        Ok(STATUS_OK) => Ok(Delivery::Late),
        Ok(status) => {
            debug!(status, "caddy does not hold the new configuration, running configuration unknown");
            Err(DeliverError::Unknown { step: RELOAD_STEP })
        }
        Err(failure) => {
            let kind = failure.kind();
            debug!(?kind, "caddy admin socket gave no answer, running configuration unknown");
            Err(DeliverError::Unknown { step: RELOAD_STEP })
        }
    }
}


/// `caddy validate` then `caddy reload` of the same staged file, the admin endpoint named explicitly; a failed validate never reloads.
pub fn run_steps(
    settings: &ApplySettings,
    program: (RunnerFn, &OwnedFd, &Path),
    staged: &str,
    admin: &AdminDirectory,
    id: &str,
) -> Result<Delivery, DeliverError> {
    let address = format!("{ADMIN_LISTEN_PREFIX}{}", settings.admin_socket);
    let validate = ["validate", "--config", staged].map(str::to_owned);
    let reload = ["reload", "--config", staged, "--address", &address].map(str::to_owned);
    run_step(settings, program, VALIDATE_STEP, &validate)?;
    let outcome = run_step(settings, program, RELOAD_STEP, &reload);
    let ambiguous = matches!(outcome, Err(DeliverError::Failed { .. } | DeliverError::TimedOut { .. }));
    if ambiguous {
        confirm_late(settings, admin, id)
    } else {
        outcome.map(|()| Delivery::Confirmed)
    }
}


/// The bytes Caddy reads: the rendered JSON with the one key placeholder replaced by the key, never kept anywhere else.
pub fn staged_json(applied: &Applied) -> Result<SecretString, DeliverError> {
    match &applied.front_key {
        Some(key) => {
            let mut document: Value = serde_json::from_str(&applied.json).map_err(|_| DeliverError::Stage)?;
            let slot = document.pointer_mut(FRONT_KEY_POINTER).ok_or(DeliverError::Stage)?;
            *slot = Value::String(key.expose_secret().to_owned());
            serde_json::to_string_pretty(&document)
                .map(SecretString::from)
                .map_err(|_| DeliverError::Stage)
        }
        None => Ok(SecretString::from(applied.json.clone())),
    }
}


/// Stages, validates and loads one rendered file, then makes it the final file; on any failure the staged file goes and the old one stays.
pub fn deliver(applied: &Applied, runner: RunnerFn, probe: Option<&AuditProbeFn>) -> Result<Delivery, DeliverError> {
    deliver_with(applied, runner, probe, directory_identity)
}


/// Device and inode of an open directory, read on the handle.
pub fn directory_identity(directory: &OwnedFd) -> io::Result<(u64, u64)> {
    fstat(directory).map(|stat| (stat.st_dev, stat.st_ino)).map_err(io::Error::from)
}


/// `out_dir` is never the routes file's directory, which the service watches: a failed delivery would stage and discard a file there forever.
pub fn check_out_dir_apart(directory: &OwnedFd, settings: &ApplySettings, identity: DirectoryIdentityFn) -> Result<(), DeliverError> {
    let routes_parent = parent_of(Path::new(&settings.routes_file));
    let routes_directory =
        open_trusted_dir(&routes_parent, geteuid().as_raw()).map_err(|inner| DeliverError::RoutesDirectory(io::Error::other(inner)))?;
    let own = identity(directory).map_err(DeliverError::RoutesDirectory)?;
    let routes = identity(&routes_directory).map_err(DeliverError::RoutesDirectory)?;
    (own != routes).then_some(()).ok_or(DeliverError::OutDirIsRoutesDirectory)
}


/// `deliver` with the directory identity reader injected.
pub fn deliver_with(
    applied: &Applied,
    runner: RunnerFn,
    probe: Option<&AuditProbeFn>,
    identity: DirectoryIdentityFn,
) -> Result<Delivery, DeliverError> {
    let settings = &applied.settings;
    let admin = open_admin_directory(&settings.admin_socket)?;
    let handle = open_trusted_program(&applied.program, geteuid().as_raw()).map_err(DeliverError::Program)?;
    let out_dir = Path::new(&settings.out_dir);
    let directory = open_trusted_dir(out_dir, geteuid().as_raw())?;
    check_out_dir_apart(&directory, settings, identity)?;
    check_target(&directory)?;
    let stale = stale_stage_names(&directory).map_err(DeliverError::Stale)?;
    let name = format!("{STAGE_PREFIX}{}{STAGE_SUFFIX}", getpid().as_raw_nonzero());
    let temporary = format!("{TEMP_PREFIX}{}{TEMP_SUFFIX}", getpid().as_raw_nonzero());
    let touched: Vec<String> = [FINAL_NAME.to_owned(), name.clone(), temporary]
        .into_iter()
        .chain(applied.ca_root.iter().map(|root| root.name.clone()))
        .chain(stale.iter().cloned())
        .collect();
    probe.iter().try_for_each(|sink| check_sink_apart(&directory, &touched, *sink))?;
    remove_names(&directory, &stale).map_err(DeliverError::Stale)?;
    applied
        .ca_root
        .iter()
        .try_for_each(|root| write_ca_root(out_dir, root))
        .map_err(DeliverError::CaRoot)?;
    let staged_path = format!("{}/{name}", settings.out_dir);
    let staged = staged_json(applied)?;
    let outcome = stage_file(&directory, &name, staged.expose_secret().as_bytes())
        .and_then(|()| run_steps(settings, (runner, &handle, &applied.program), &staged_path, &admin, &applied.id))
        .and_then(|delivery| publish(&directory, &name).map(|()| delivery));
    outcome.inspect_err(|_| discard(&directory, &name))
}


/// The hook of the engine: a refusal keeps the previous rendered file; an outcome that may differ from the engine state moves the epoch.
pub fn caddy_subscriber(runner: RunnerFn, late: Arc<AtomicBool>, epoch: Arc<AtomicU64>, probe: Option<Arc<AuditProbeFn>>) -> Subscriber<Applied> {
    Subscriber {
        section: APPLY_SECTION.to_owned(),
        validate: Box::new(move |applied| {
            let delivery = deliver(applied, runner, probe.as_deref());
            match &delivery {
                Ok(Delivery::Late) => late.store(true, Ordering::SeqCst),
                Err(DeliverError::Unknown { .. } | DeliverError::Publish(_)) => {
                    epoch.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Delivery::Confirmed) | Err(_) => (),
            }
            delivery.map(|_| ()).map_err(Into::into)
        }),
        apply: Box::new(|_applied| ()),
    }
}


/// The audit sink: `late: true` on a read-back `applied` entry, the flag cleared on every entry, the epoch moved when an applied entry is lost.
pub fn late_audit(audit: Box<SharedAuditFn>, late: Arc<AtomicBool>, epoch: Arc<AtomicU64>) -> Box<SharedAuditFn> {
    Box::new(move |mut entry| {
        let applied = entry.parameters.get(RESULT_PARAMETER).is_some_and(|value| value == APPLIED_RESULT);
        let was_late = late.swap(false, Ordering::SeqCst);
        if applied && was_late {
            entry.parameters.insert(LATE_PARAMETER.to_owned(), "true".to_owned());
        }
        let result = audit(entry);
        if applied && result.is_err() {
            epoch.fetch_add(1, Ordering::SeqCst);
        }
        result
    })
}


/// The shared audit sink as a boxed function of its own.
pub fn shared_sink(sink: &Arc<SharedAuditFn>) -> Box<SharedAuditFn> {
    let shared = Arc::clone(sink);
    Box::new(move |entry| shared(entry))
}


/// A refusal at start as one `denied` entry with the text a reload refusal uses; an audit failure is logged and the refusal is returned.
pub fn audit_start_refusal(context: &ReloadContext, audit: &SharedAuditFn, failure: ConfigError) -> ConfigError {
    audit_denied(context, audit, failure.to_string());
    failure
}


/// One `denied` entry with the fixed reason; an audit failure is logged.
pub fn audit_denied(context: &ReloadContext, audit: &SharedAuditFn, reason: String) {
    error!(%reason, "start refused");
    let entry = reload_entry(
        context,
        Outcome::Denied,
        [(RESULT_PARAMETER, REFUSED_RESULT.to_owned()), ("reason", reason)],
    );
    if let Err(audit_error) = audit(entry) {
        error!(%audit_error, "cannot audit the refused start");
    }
}


/// The first delivery's failure, an unknown outcome included, as one `denied` entry before the start stops.
pub fn audit_first_delivery_failure(context: &ReloadContext, audit: &SharedAuditFn, failure: DeliverError) -> OpenError {
    audit_denied(context, audit, format!("the first configuration was refused: {failure}"));
    OpenError::Deliver(failure)
}


/// The refusal a start would meet, found without an audit sink.
pub fn start_refusal(settings_file: &Path, program: &Path) -> Option<ConfigError> {
    load_trusted_settings(settings_file, program)
        .and_then(|running| load_applied(&running, (settings_file, program), &AtomicU64::new(0)))
        .err()
}


/// The one place production names the Caddy program.
pub fn production_program() -> &'static Path {
    Path::new(CADDY_PROGRAM)
}


/// `open_apply` behind a sink that may have failed to open: then nothing can be audited, and the error names the sink and any refusal.
pub fn open_apply_audited(
    settings_file: &Path,
    runner: RunnerFn,
    sink: Result<Box<SharedAuditFn>, AuditError>,
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    open_apply_audited_with_program(settings_file, production_program(), runner, sink, context)
}


/// `open_apply_audited` with the program named by the caller; the parameter exists for tests, production passes the const.
pub fn open_apply_audited_with_program(
    settings_file: &Path,
    program: &Path,
    runner: RunnerFn,
    sink: Result<Box<SharedAuditFn>, AuditError>,
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    open_apply_audited_guarded(settings_file, (program, runner), (sink, None), context)
}


/// `open_apply_audited_with_program` with the audit sink's identity probe, which every delivery checks.
pub fn open_apply_audited_guarded(
    settings_file: &Path,
    (program, runner): (&Path, RunnerFn),
    (sink, probe): (Result<Box<SharedAuditFn>, AuditError>, Option<Arc<AuditProbeFn>>),
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    match sink {
        Ok(audit) => open_apply_guarded(settings_file, (program, runner), (audit, probe), context),
        Err(sink_failure) => Err(match start_refusal(settings_file, program) {
            Some(refusal) => OpenError::NoSinkAndRefused {
                sink: Box::new(sink_failure),
                refusal: Box::new(refusal),
            },
            None => OpenError::NoSink(sink_failure),
        }),
    }
}


/// Loads the settings and the first configuration, delivers it (any refusal fails the start) and audits it as applied; later reloads do the same.
pub fn open_apply(
    settings_file: &Path,
    runner: RunnerFn,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    open_apply_with_program(settings_file, production_program(), runner, audit, context)
}


/// `open_apply` with the program named by the caller; the parameter exists for tests, production passes the const.
pub fn open_apply_with_program(
    settings_file: &Path,
    program: &Path,
    runner: RunnerFn,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    open_apply_guarded(settings_file, (program, runner), (audit, None), context)
}


/// `open_apply_with_program` where every delivery first checks, through `probe`, that the audit sink is none of the files it creates or replaces.
pub fn open_apply_guarded(
    settings_file: &Path,
    (program, runner): (&Path, RunnerFn),
    (audit, probe): (Box<SharedAuditFn>, Option<Arc<AuditProbeFn>>),
    context: ReloadContext,
) -> Result<ReloadEngine<Applied>, OpenError> {
    let sink: Arc<SharedAuditFn> = Arc::from(audit);
    let refused = |failure| audit_start_refusal(&context, sink.as_ref(), failure);
    let running = load_trusted_settings(settings_file, program).map_err(refused)?;
    let epoch = Arc::new(AtomicU64::new(0));
    let late = Arc::new(AtomicBool::new(false));
    let loader_epoch = Arc::clone(&epoch);
    let loader_file: PathBuf = settings_file.to_path_buf();
    let loader_program: PathBuf = program.to_path_buf();
    let engine = open_engine(
        Box::new(move || load_applied(&running, (&loader_file, &loader_program), &loader_epoch)),
        applied_state,
        vec![caddy_subscriber(runner, Arc::clone(&late), Arc::clone(&epoch), probe.clone())],
        late_audit(shared_sink(&sink), Arc::clone(&late), epoch),
        context.clone(),
    )
    .map_err(refused)?;
    let delivery = deliver(&current_config(&engine), runner, probe.as_deref())
        .map_err(|failure| audit_first_delivery_failure(&context, sink.as_ref(), failure))?;
    late.store(delivery == Delivery::Late, Ordering::SeqCst);
    let entry = reload_entry(
        &engine.context,
        Outcome::Success,
        [(RESULT_PARAMETER, APPLIED_RESULT.to_owned()), ("diff", START_DIFF.to_owned())],
    );
    (engine.audit)(entry).map_err(OpenError::Audit)?;
    Ok(engine)
}
