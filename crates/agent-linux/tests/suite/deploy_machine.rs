//! A machine for the deploy tests: a runner that answers as apt and dpkg do (texts measured on Ubuntu 24.04) from files under the run's own directory.
use agent_linux::deploy::{dpkg_architecture, APT_CACHE_PATH, APT_GET_PATH, DPKG_QUERY_PATH};
use agent_linux::deploy_run::{CaptureMode, DeploySpec, StepResult};
use agent_linux::error::DeployRunError;
use agent_linux::model::SYSTEMCTL_PATH;
use secrecy::SecretSlice;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};


/// Every call, one line each, with everything the child is given.
pub const CALLS: &str = "machine-calls";


/// The names the package lists offer, one per line.
pub const NAMES: &str = "machine-names";


/// What `dpkg-query` prints with exit 0; without the file it knows no such package.
pub const RECORD: &str = "machine-record";


/// The record once the installer has run; without the file a successful install records the commanded version.
pub const RECORD_AFTER: &str = "machine-record-after";


/// What a failing installer prints; without the file it succeeds.
pub const REFUSED: &str = "machine-refused";


/// What a succeeding installer prints.
pub const PRINTED: &str = "machine-printed";


/// The state word of the service; without the file the unit is unknown.
pub const SERVICE: &str = "machine-service";


/// The deploy state file as the installer found it.
pub const SEEN_STATE: &str = "machine-seen-state";


/// The audit log as the installer found it.
pub const SEEN_AUDIT: &str = "machine-seen-audit";


/// Present: the installer finds an outcome line already written.
pub const SEEN_LINE: &str = "machine-seen-line";


pub const AUDIT: &str = "audit";


pub const EVENTS: &str = "events";


const APT_FAILURE: i32 = 100;


const INACTIVE_EXIT: i32 = 3;


const UNKNOWN_UNIT_EXIT: i32 = 4;


const BAD_EXIT: i32 = 9;


const SIGKILL: i32 = 9;


/// The file that breaks a program: its content is one of the words of `broken`.
pub fn fault_file(program: &str) -> String {
    format!("machine-fault-{}", program.rsplit('/').next().unwrap_or(program))
}


pub fn native() -> &'static str {
    dpkg_architecture(std::env::consts::ARCH)
}


pub fn installed(version: &str) -> String {
    format!("ii |{version}|{}\n", native())
}


fn text_of(path: PathBuf) -> Option<String> {
    fs::read_to_string(path).ok()
}


fn text_or_empty(path: PathBuf) -> String {
    text_of(path).into_iter().collect()
}


fn step(exit: i32, text: &str) -> StepResult {
    StepResult {
        exit,
        head: SecretSlice::from(text.as_bytes().to_vec()),
        dropped: 0,
        pipe_held: false,
    }
}


fn broken(fault: &str, answer: StepResult) -> Result<StepResult, DeployRunError> {
    match fault {
        "exit" => Ok(StepResult { exit: BAD_EXIT, ..answer }),
        "held" => Ok(StepResult { pipe_held: true, ..answer }),
        "dropped" => Ok(StepResult { dropped: 1, ..answer }),
        "deadline" => Err(DeployRunError::Deadline),
        "killed" => Err(DeployRunError::Signalled(SIGKILL)),
        "too_large" => Err(DeployRunError::TooLarge(1)),
        "not_started" => Err(DeployRunError::Spawn(io::ErrorKind::NotFound)),
        _ => std::panic::resume_unwind(Box::new("the runner unwinds")),
    }
}


fn listing(root: &Path, prefix: &str) -> StepResult {
    let names = text_or_empty(root.join(NAMES));
    let listed: String = names
        .lines()
        .filter(|name| name.starts_with(prefix))
        .map(|name| format!("{name}\n"))
        .collect();
    step(0, &listed)
}


fn record(root: &Path, package: &str) -> StepResult {
    text_of(root.join(RECORD)).map_or_else(
        || step(1, &format!("dpkg-query: no packages found matching {package}\n")),
        |line| step(0, &line),
    )
}


fn service(root: &Path) -> StepResult {
    match text_of(root.join(SERVICE)).as_deref() {
        Some("active\n") => step(0, "active\n"),
        Some(other) => step(INACTIVE_EXIT, other),
        None => step(UNKNOWN_UNIT_EXIT, "inactive\n"),
    }
}


fn copy_if_present(from: &Path, to: &Path) -> io::Result<()> {
    if from.is_file() {
        fs::copy(from, to)?;
    }
    Ok(())
}


fn install(root: &Path, wanted: &str) -> io::Result<StepResult> {
    copy_if_present(&root.join("deploy-state"), &root.join(SEEN_STATE))?;
    copy_if_present(&root.join(AUDIT), &root.join(SEEN_AUDIT))?;
    copy_if_present(&root.join(EVENTS), &root.join(SEEN_LINE))?;
    let refused = text_of(root.join(REFUSED));
    let version = wanted.split_once('=').map(|(_name, version)| installed(version));
    let after = text_of(root.join(RECORD_AFTER)).or_else(|| version.filter(|_| refused.is_none()));
    if let Some(line) = after {
        fs::write(root.join(RECORD), line)?;
    }
    Ok(refused.map_or_else(|| step(0, &text_or_empty(root.join(PRINTED))), |text| step(APT_FAILURE, &text)))
}


fn answer(spec: &DeploySpec) -> io::Result<StepResult> {
    let root = spec.directory.as_path();
    let last = spec.arguments.last().map_or_else(String::new, |word| word.to_string_lossy().into_owned());
    match spec.program {
        APT_CACHE_PATH => Ok(listing(root, &last)),
        DPKG_QUERY_PATH => Ok(record(root, &last)),
        SYSTEMCTL_PATH => Ok(service(root)),
        APT_GET_PATH => install(root, &last),
        _ => Err(io::ErrorKind::NotFound.into()),
    }
}


/// The runner: notes the call, acts, then breaks the answer when a fault is planted for the program.
pub fn machine_run(spec: &DeploySpec, mode: CaptureMode) -> Result<StepResult, DeployRunError> {
    let root = &spec.directory;
    let call = format!(
        "{} {:?} {:?} {mode:?} {:?}\n",
        spec.program, spec.arguments, spec.environment, spec.deadline
    );
    crate::support::append(&root.join(CALLS), &call).map_err(|error| DeployRunError::Pipe(error.kind()))?;
    let answered = answer(spec).map_err(|error| DeployRunError::Pipe(error.kind()))?;
    match text_of(root.join(fault_file(spec.program))) {
        Some(fault) => broken(&fault, answered),
        None => Ok(answered),
    }
}


const ENVIRONMENT_TEXT: &str = r#"[("LC_ALL", "C"), ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), ("DEBIAN_FRONTEND", "noninteractive")]"#;


pub fn names_call(package: &str) -> String {
    format!(r#"/usr/bin/apt-cache ["pkgnames", "--", "{package}"] {ENVIRONMENT_TEXT} Probe(4113534) 30s"#)
}


pub fn record_call(package: &str) -> String {
    let format = "-f=${db:Status-Abbrev}|${Version}|${Architecture}\\n";
    format!(r#"/usr/bin/dpkg-query ["-W", "{format}", "--", "{package}"] {ENVIRONMENT_TEXT} Probe(65536) 30s"#)
}


pub fn install_call(wanted: &str) -> String {
    let options = r#""-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Use-Pty=0""#;
    let words = format!(r#"["install", "-y", "--no-install-recommends", "--no-remove", {options}, "--", "{wanted}"]"#);
    format!("/usr/bin/apt-get {words} {ENVIRONMENT_TEXT} Mutating(65536) 900s")
}


pub fn service_call(unit: &str) -> String {
    format!(r#"/usr/bin/systemctl ["is-active", "--", "{unit}"] {ENVIRONMENT_TEXT} Probe(65536) 30s"#)
}


pub fn calls(root: &Path) -> Vec<String> {
    text_or_empty(root.join(CALLS)).lines().map(str::to_owned).collect()
}
