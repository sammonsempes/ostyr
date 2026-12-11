//! The rules of the YARA scan: a root-owned directory judged entry by entry, compiled by `yr` through ndr, and the private work directory kept clean.

use crate::model::StateDir;
use crate::quarantine::identity_of;
use crate::types::{BetweenFn, LoadRulesFn};
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError, GROUP_OTHER_WRITE};
use ndr::error::NdrError;
use ndr::exec::check_program;
use ndr::model::{Limits, Yr};
use ndr::rules::{describe, load_rules, Rules};
use rustix::fs::{fstat, mkdirat, openat, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use tracing::{info, warn};


pub const YR_PATH: &str = "/usr/lib/ostyr-agent/yr";


pub const YARA_RULES_DIR: &str = "/etc/ostyr-agent/yara";


pub const WORK_DIR_NAME: &str = "yara-work";


pub const LEFTOVER_PREFIX: &[u8] = b"ndr-rules-";


pub const INCLUDE_WORD: &[u8] = b"include";


pub const ROOT_UID: u32 = 0;


pub const MAX_RULE_FILES: usize = 256;


pub const MAX_RULE_BYTES: u64 = 1_048_576;


pub const COMPILE_SECONDS: u64 = 60;


pub const SCAN_FILE_SECONDS: u64 = 10;


pub const MAX_YR_OUTPUT_BYTES: usize = 65_536;


pub const MAX_LEFTOVER_ENTRIES: usize = 1_024;


pub const DOT_ENTRIES: usize = 2;


pub const WORD_NO_RULES: &str = "no_rules";


pub const WORD_PROGRAM_REFUSED: &str = "program_refused";


pub const WORD_RULES_REFUSED: &str = "rules_refused";


pub const WORD_RULES_FAILED: &str = "rules_failed";


pub const REASON_NOT_REGULAR: &str = "rule_not_regular";


pub const REASON_NOT_ROOT: &str = "rule_not_owned_by_root";


pub const REASON_WRITABLE: &str = "rule_writable_by_group_or_others";


pub const REASON_SHARED: &str = "rule_has_other_links";


pub const REASON_CHANGED: &str = "rule_changed_while_judged";


pub const REASON_TOO_LARGE: &str = "rule_too_large";


pub const REASON_INCLUDE: &str = "rule_includes_a_file";


pub const REASON_TOO_MANY: &str = "too_many_rule_files";


pub const REASON_UNREADABLE: &str = "rules_unreadable";


pub const REASON_WORK_DIR: &str = "work_dir_untrusted";


const RULE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


/// Why the rules of a scan are not available; the word is what the audit carries, the reason only what the log carries.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RulesFault {
    #[error("no rules")]
    NoRules,
    #[error("the yr program is refused")]
    ProgramRefused,
    #[error("the rules are refused: {0}")]
    RulesRefused(&'static str),
    #[error("the rules did not compile")]
    RulesFailed,
    #[error("the work directory is refused: {0}")]
    WorkDirRefused(&'static str),
}


impl From<Errno> for RulesFault {
    fn from(errno: Errno) -> Self {
        let code = errno.raw_os_error();
        warn!(code, "a rule file or directory cannot be read");
        Self::RulesRefused(REASON_UNREADABLE)
    }
}


impl From<io::Error> for RulesFault {
    fn from(error: io::Error) -> Self {
        let code = error.raw_os_error();
        warn!(code, "a rule file cannot be read");
        Self::RulesRefused(REASON_UNREADABLE)
    }
}


/// What one start-up cleanup of the work directory did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Leftovers {
    pub removed: u64,
    pub kept: u64,
    pub omitted: bool,
}


/// The fixed word the audit carries for a fault.
pub fn fault_word(fault: &RulesFault) -> &'static str {
    match fault {
        RulesFault::NoRules => WORD_NO_RULES,
        RulesFault::ProgramRefused => WORD_PROGRAM_REFUSED,
        RulesFault::RulesRefused(_) => WORD_RULES_REFUSED,
        RulesFault::RulesFailed | RulesFault::WorkDirRefused(_) => WORD_RULES_FAILED,
    }
}


/// The limits of every scan: rule and output sizes, the compile and per-file deadlines, all consts.
pub fn scan_limits() -> Limits {
    Limits {
        max_file_bytes: crate::scan_walk::MAX_SCAN_FILE_BYTES,
        max_rule_bytes: MAX_RULE_BYTES,
        max_rule_files: MAX_RULE_FILES,
        scan_timeout: Duration::from_secs(SCAN_FILE_SECONDS),
        compile_timeout: Duration::from_secs(COMPILE_SECONDS),
        max_output_bytes: MAX_YR_OUTPUT_BYTES,
        ..Limits::default()
    }
}


/// `yr` at its const path, with its private work directory below the state directory.
pub fn scan_yr(state_dir: &Path) -> Yr {
    Yr {
        program: PathBuf::from(YR_PATH),
        work_dir: state_dir.join(WORK_DIR_NAME),
    }
}


fn ensure(ok: bool, reason: &'static str) -> Result<(), RulesFault> {
    ok.then_some(()).ok_or(RulesFault::RulesRefused(reason))
}


/// A rule file is a regular file owned by root, closed to group and others, with no other link.
pub fn judge_rule(stat: &Stat) -> Result<(), RulesFault> {
    ensure(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile, REASON_NOT_REGULAR)?;
    ensure(stat.st_uid == ROOT_UID, REASON_NOT_ROOT)?;
    ensure(stat.st_mode & GROUP_OTHER_WRITE == 0, REASON_WRITABLE)?;
    ensure(stat.st_nlink == 1, REASON_SHARED)
}


/// Whether the text names `include` anywhere: refused whole, a false refusal is the price of never reading a second file.
pub fn contains_include(text: &[u8]) -> bool {
    text.windows(INCLUDE_WORD.len()).any(|window| window == INCLUDE_WORD)
}


/// The refusal of the rules directory itself; a missing one is no rules.
pub fn rules_dir_fault(error: TrustedDirError) -> RulesFault {
    match error {
        TrustedDirError::Refused(reason) => RulesFault::RulesRefused(reason),
        TrustedDirError::Io(source) if source.kind() == io::ErrorKind::NotFound => RulesFault::NoRules,
        TrustedDirError::Io(source) => RulesFault::from(source),
    }
}


fn is_dot(name: &CStr) -> bool {
    name.to_bytes() == b"." || name.to_bytes() == b".."
}


/// At most `limit + DOT_ENTRIES` raw names of a directory, `.` and `..` included.
pub fn list_names(dir: &OwnedFd, limit: usize) -> Result<Vec<CString>, Errno> {
    Dir::read_from(dir).and_then(|entries| {
        entries
            .take(limit.saturating_add(DOT_ENTRIES))
            .map(|entry| entry.map(|found| found.file_name().to_owned()))
            .collect()
    })
}


/// The names of the entries, `.` and `..` left out; more than `max_files` is refused, none is no rules.
pub fn rule_names(dir: &OwnedFd, max_files: usize) -> Result<Vec<CString>, RulesFault> {
    let names = list_names(dir, max_files.saturating_add(1))?
        .into_iter()
        .filter(|name| !is_dot(name))
        .collect::<Vec<_>>();
    ensure(names.len() <= max_files, REASON_TOO_MANY)?;
    names.is_empty().then_some(()).map_or(Ok(names), |()| Err(RulesFault::NoRules))
}


/// No hook: production goes straight from the listing to the open.
pub fn no_between(_dir: &OwnedFd, _name: &CStr) {}


/// One rule file judged by `fstatat`, opened without following, judged again on the handle with the same identity, read under the cap and searched for `include`.
pub fn check_rule(dir: &OwnedFd, name: &CStr, max_bytes: u64, between: BetweenFn) -> Result<(), RulesFault> {
    let listed = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    judge_rule(&listed)?;
    between(dir, name);
    let mut file = File::from(openat(dir, name, RULE_FLAGS, Mode::empty())?);
    let opened = fstat(&file)?;
    judge_rule(&opened)?;
    ensure(identity_of(&listed) == identity_of(&opened), REASON_CHANGED)?;
    let mut text = Vec::new();
    file.by_ref().take(max_bytes.saturating_add(1)).read_to_end(&mut text)?;
    ensure(u64::try_from(text.len()).is_ok_and(|length| length <= max_bytes), REASON_TOO_LARGE)?;
    ensure(!contains_include(&text), REASON_INCLUDE)
}


/// The whole rules directory judged: trusted directory, entry count, then every entry through `check_rule`.
pub fn check_rules_dir_with(dir: &Path, limits: &Limits, between: BetweenFn) -> Result<(), RulesFault> {
    let handle = open_trusted_dir(dir, ROOT_UID).map_err(rules_dir_fault)?;
    rule_names(&handle, limits.max_rule_files)?
        .iter()
        .try_for_each(|name| check_rule(&handle, name, limits.max_rule_bytes, between))
}


/// `check_rules_dir_with` for production.
pub fn check_rules_dir(dir: &Path, limits: &Limits) -> Result<(), RulesFault> {
    check_rules_dir_with(dir, limits, no_between)
}


/// What the refusal of the program or the failure of the load means for the scan; the cause reaches the log only.
pub fn load_fault(error: &NdrError) -> RulesFault {
    let cause = describe(error);
    warn!(cause = %cause, "the rules were not compiled");
    match error {
        NdrError::NoRules => RulesFault::NoRules,
        NdrError::Program { .. } => RulesFault::ProgramRefused,
        _ => RulesFault::RulesFailed,
    }
}


/// The program is judged first, then the rules directory, then `load_rules` compiles; the load is injected so every failure is testable.
pub fn compile_rules_with(yr: &Yr, dir: &Path, limits: &Limits, load: LoadRulesFn) -> Result<Rules, RulesFault> {
    check_program(yr).map_err(|error| load_fault(&error))?;
    check_rules_dir(dir, limits)?;
    load(yr, dir, limits).map_err(|error| load_fault(&error))
}


/// The rules of `dir` compiled with the scan limits; each scan calls this at its start.
pub fn compile_scan_rules(yr: &Yr, dir: &Path) -> Result<Rules, RulesFault> {
    compile_rules_with(yr, dir, &scan_limits(), load_rules)
}


/// Creates `yara-work` through the state handle, then opens it by path through `open_trusted_dir` and checks both name the same directory.
pub fn prepare_work_dir(state: &StateDir, yr: &Yr) -> Result<OwnedFd, RulesFault> {
    let made = mkdirat(&state.handle, WORK_DIR_NAME, Mode::RWXU);
    made.or_else(|errno| (errno == Errno::EXIST).then_some(()).ok_or(errno))?;
    let below = openat(&state.handle, WORK_DIR_NAME, DIRECTORY_FLAGS, Mode::empty())?;
    let trusted = open_trusted_dir(&yr.work_dir, geteuid().as_raw()).map_err(|_refused| RulesFault::WorkDirRefused(REASON_WORK_DIR))?;
    ensure_same_directory(&below, &trusted)?;
    Ok(trusted)
}


fn ensure_same_directory(first: &OwnedFd, second: &OwnedFd) -> Result<(), RulesFault> {
    let same = identity_of(&fstat(first)?) == identity_of(&fstat(second)?);
    same.then_some(()).ok_or(RulesFault::WorkDirRefused(REASON_WORK_DIR))
}


/// Removes one `ndr-rules-*` workspace: a directory owned by this user, opened without following and of the identity that was listed; its files are unlinked, then it.
pub fn remove_leftover(work: &OwnedFd, name: &CStr, between: BetweenFn) -> Result<(), Errno> {
    let listed = statat(work, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let owned = FileType::from_raw_mode(listed.st_mode) == FileType::Directory && listed.st_uid == geteuid().as_raw();
    owned.then_some(()).ok_or(Errno::PERM)?;
    between(work, name);
    let inside = openat(work, name, DIRECTORY_FLAGS, Mode::empty())?;
    (identity_of(&fstat(&inside)?) == identity_of(&listed)).then_some(()).ok_or(Errno::PERM)?;
    list_names(&inside, MAX_LEFTOVER_ENTRIES)?
        .iter()
        .filter(|child| !is_dot(child))
        .try_for_each(|child| unlinkat(&inside, child.as_c_str(), AtFlags::empty()))?;
    unlinkat(work, name, AtFlags::REMOVEDIR)
}


/// A workspace that stayed: only its errno is logged.
pub fn log_kept(errno: Errno) -> bool {
    let code = errno.raw_os_error();
    warn!(code, "a left-over rule workspace was kept");
    false
}


/// Start-up cleanup of the work directory: every `ndr-rules-*` left by a killed scan is removed, the count goes on one log line.
pub fn clean_leftovers_with(work: &OwnedFd, between: BetweenFn) -> Result<Leftovers, RulesFault> {
    let listed = list_names(work, MAX_LEFTOVER_ENTRIES.saturating_add(1))?;
    let names = listed
        .iter()
        .filter(|name| name.to_bytes().starts_with(LEFTOVER_PREFIX))
        .take(MAX_LEFTOVER_ENTRIES)
        .collect::<Vec<_>>();
    let removed = names
        .iter()
        .filter(|name| remove_leftover(work, name, between).map_or_else(log_kept, |()| true))
        .count() as u64;
    let kept = (names.len() as u64).saturating_sub(removed);
    let omitted = listed.len() > MAX_LEFTOVER_ENTRIES + DOT_ENTRIES;
    info!(removed, kept, omitted, "left-over rule workspaces cleaned");
    Ok(Leftovers { removed, kept, omitted })
}


/// `clean_leftovers_with` for production.
pub fn clean_leftovers(work: &OwnedFd) -> Result<Leftovers, RulesFault> {
    clean_leftovers_with(work, no_between)
}
