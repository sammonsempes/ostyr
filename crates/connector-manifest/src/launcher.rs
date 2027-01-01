use seccompiler::{
    apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule, TargetArch,
};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};
use thiserror::Error;


pub const CLONE_NEWTIME: u64 = 0x80;


pub const CLONE_FLAGS_ARGUMENT: u8 = 0;


pub const FAILURE_EXIT: u8 = 126;


pub const USAGE_EXIT: u8 = 2;


pub const SEPARATOR: &str = "--";


/// The refusals of the launcher; none carries program or argument text.
#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("the seccomp filter could not be built or installed: {0}")]
    Seccomp(#[from] seccompiler::Error),
    #[error("the seccomp filter could not be built: {0}")]
    Build(#[from] seccompiler::BackendError),
    #[error("the architecture has no seccomp table: {0}")]
    Architecture(#[source] seccompiler::BackendError),
    #[error("the program could not be started: {0}")]
    Exec(#[source] io::Error),
    #[error("no program was given")]
    NoProgram,
}


/// Namespace and mount calls a connector never needs; the launcher is the only place `unshare` of the chain is already behind it.
pub fn denied_calls() -> Vec<i64> {
    vec![
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ]
}


pub fn namespace_flags() -> Vec<u64> {
    [
        libc::CLONE_NEWNS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
    ]
    .into_iter()
    .filter_map(|flag| u64::try_from(flag).ok())
    .chain(std::iter::once(CLONE_NEWTIME))
    .collect()
}


/// One rule per namespace bit of `clone`'s flags (rules of one call are alternatives).
pub fn clone_rules() -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
    namespace_flags()
        .into_iter()
        .map(|flag| {
            SeccompCondition::new(CLONE_FLAGS_ARGUMENT, SeccompCmpArgLen::Dword, SeccompCmpOp::MaskedEq(flag), flag)
                .and_then(|condition| SeccompRule::new(vec![condition]))
        })
        .collect()
}


pub fn errno_value(code: i32) -> u32 {
    u32::try_from(code).unwrap_or(u32::MAX)
}


/// Everything listed fails with EPERM, `clone` only with a namespace flag; everything else is allowed.
pub fn refusal_program(architecture: TargetArch) -> Result<BpfProgram, seccompiler::BackendError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = denied_calls().into_iter().map(|call| (call, Vec::new())).collect();
    rules.insert(libc::SYS_clone, clone_rules()?);
    SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(errno_value(libc::EPERM)), architecture)?.try_into()
}


/// `clone3` carries its flags in memory, so it is refused as unknown (ENOSYS) and the C library falls back to `clone`.
pub fn clone3_program(architecture: TargetArch) -> Result<BpfProgram, seccompiler::BackendError> {
    let rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::from([(libc::SYS_clone3, Vec::new())]);
    SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(errno_value(libc::ENOSYS)), architecture)?.try_into()
}


pub fn current_architecture() -> Result<TargetArch, LauncherError> {
    TargetArch::try_from(std::env::consts::ARCH).map_err(LauncherError::Architecture)
}


/// Installs both filters on the calling thread (the launcher is single-threaded); `no_new_privs` is set by the installer.
pub fn install_filters() -> Result<(), LauncherError> {
    let architecture = current_architecture()?;
    apply_filter(&refusal_program(architecture)?)?;
    apply_filter(&clone3_program(architecture)?)?;
    Ok(())
}


/// The arguments are `-- <program> <arguments...>`; the filters go in first, then the program replaces the launcher.
pub fn launch(arguments: &[String]) -> LauncherError {
    launch_with(arguments, install_filters)
}


/// `launch` with the filter installer injected, so a refused installation is tested without touching the test process.
pub fn launch_with(arguments: &[String], install: fn() -> Result<(), LauncherError>) -> LauncherError {
    match arguments.split_first() {
        Some((separator, [program, rest @ ..])) if separator == SEPARATOR => match install() {
            Ok(()) => LauncherError::Exec(Command::new(program).args(rest).exec()),
            Err(error) => error,
        },
        _ => LauncherError::NoProgram,
    }
}


/// The process result of the launcher binary: it only returns when something failed, and says so once on stderr.
pub fn launcher_exit(arguments: &[String], stderr: &mut dyn Write) -> ExitCode {
    let error = launch(arguments);
    let code = if matches!(error, LauncherError::NoProgram) {
        USAGE_EXIT
    } else {
        FAILURE_EXIT
    };
    if writeln!(stderr, "ostyr-seccomp-launch: {error}").is_err() {
        log::warn!("the launcher could not report its failure");
    }
    ExitCode::from(code)
}
