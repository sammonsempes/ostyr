//! A machine for the deploy tests: a runner that answers as apt and dpkg do (texts measured on Ubuntu 24.04) from files under the run's own directory.
use agent_linux::deploy::{dpkg_architecture, APT_CACHE_PATH, APT_GET_PATH, DPKG_PATH, DPKG_QUERY_PATH};
use agent_linux::deploy_remove::APT_MARK_PATH;
use agent_linux::deploy_run::{CaptureMode, DeploySpec, StepResult};
use agent_linux::error::DeployRunError;
use agent_linux::model::SYSTEMCTL_PATH;
use rustix::fs::{mkfifoat, Mode, CWD};
use secrecy::SecretSlice;
use std::fs;
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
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


/// What `apt-cache policy` prints; without the file, that nothing is offered.
pub const POLICY: &str = "machine-policy";


/// What a failing rollback prints; without the file it succeeds.
pub const RESTORE_REFUSED: &str = "machine-restore-refused";


/// The record once a rollback has run; without the file a rollback leaves what it was asked for.
pub const RECORD_RESTORED: &str = "machine-record-restored";


/// The answers of systemd to a count of restarts, one line each; the last one stays.
pub const RESTARTS: &str = "machine-restarts";


/// What the installer does to the deploy state file: a word of `meddle`, or the text it writes there.
pub const MEDDLE: &str = "machine-meddle";


/// The records of the other packages of the machine: state, name and architecture.
pub const OTHERS: &str = "machine-others";


/// Those records once the installer has run; without the file it changes none.
pub const OTHERS_AFTER: &str = "machine-others-after";


/// Those records once a rollback has run; without the file it changes none.
pub const OTHERS_RESTORED: &str = "machine-others-restored";


/// What dpkg prints when it refuses a removal in the run without effect; without the file it accepts.
pub const REHEARSAL_REFUSED: &str = "machine-rehearsal-refused";


/// What dpkg prints when it refuses the removal itself.
pub const REMOVAL_REFUSED: &str = "machine-removal-refused";


/// Present: `apt-mark` changes nothing.
pub const MARK_STAYS: &str = "machine-mark-stays";


pub const REHEARSAL_FAULT: &str = "machine-fault-rehearsal";


pub const REMOVAL_FAULT: &str = "machine-fault-removal";


/// Breaks the reading of the state letters of one package.
pub const LETTERS_FAULT: &str = "machine-fault-letters";


/// Breaks every reading of the records of the whole machine; followed by `-<n>`, the one of that number only.
pub const LIST_FAULT: &str = "machine-fault-list";


/// The name of the fault that breaks the return to a version, and not the install before it.
pub const RESTORE_FAULT: &str = "machine-fault-restore";


pub const STATE: &str = "deploy-state";


pub const AUDIT: &str = "audit";


pub const EVENTS: &str = "events";


const APT_FAILURE: i32 = 100;


const INACTIVE_EXIT: i32 = 3;


const UNKNOWN_UNIT_EXIT: i32 = 4;


const BAD_EXIT: i32 = 9;


const OPEN_MODE: u32 = 0o640;


const FIFO_MODE: u32 = 0o600;


const LONG_STATE_BYTES: usize = 5_000;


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


/// The version table of a package, each version with the sources that offer it.
pub fn policy_text(package: &str, versions: &[(&str, &[&str])]) -> String {
    let table: String = versions
        .iter()
        .map(|(version, sources)| {
            let lines: String = sources.iter().map(|source| format!("        500 {source}\n")).collect();
            format!("     {version} 500\n{lines}")
        })
        .collect();
    format!("{package}:\n  Installed: (none)\n  Candidate: (none)\n  Version table:\n{table}")
}


fn restarts(root: &Path) -> io::Result<StepResult> {
    let text = text_of(root.join(RESTARTS)).unwrap_or_else(|| "NRestarts=0\n".to_owned());
    let first = text.split_inclusive('\n').next().map(str::to_owned).into_iter().collect::<String>();
    if first.len() < text.len() {
        fs::write(root.join(RESTARTS), text.get(first.len()..).into_iter().collect::<String>())?;
    }
    Ok(step(0, &first))
}


/// dpkg drops an epoch of zero, the only case the tests compare.
fn compare(words: &[String]) -> StepResult {
    let plain = |version: &str| version.strip_prefix("0:").unwrap_or(version).to_owned();
    match words {
        [_action, first, _relation, second] if plain(first) == plain(second) => step(0, ""),
        _ => step(1, ""),
    }
}


/// Changes the state file while the installer runs.
fn meddle(root: &Path) -> io::Result<()> {
    let state = root.join(STATE);
    let other = root.join("other-file");
    match text_of(root.join(MEDDLE)).as_deref() {
        None => Ok(()),
        Some("missing") => fs::remove_file(&state),
        Some("open mode") => fs::set_permissions(&state, fs::Permissions::from_mode(OPEN_MODE)),
        Some("hard link") => fs::hard_link(&state, &other),
        Some("symlink") => fs::rename(&state, &other).and_then(|()| symlink(&other, &state)),
        Some("fifo") => fs::remove_file(&state).and_then(|()| make_fifo(&state)),
        Some("long") => fs::write(&state, " ".repeat(LONG_STATE_BYTES)),
        Some(text) => fs::write(&state, text),
    }
}


pub fn make_fifo(path: &Path) -> io::Result<()> {
    Ok(mkfifoat(CWD, path, Mode::from_raw_mode(FIFO_MODE))?)
}


/// The second `apt-get` of a run: back to a version.
fn restore(root: &Path, wanted: &str) -> io::Result<StepResult> {
    copy_if_present(&root.join(OTHERS_RESTORED), &root.join(OTHERS))?;
    let refused = text_of(root.join(RESTORE_REFUSED));
    let asked = wanted
        .split_once('=')
        .map(|(_name, version)| installed(version))
        .into_iter()
        .collect::<String>();
    let after = text_of(root.join(RECORD_RESTORED)).or_else(|| refused.is_none().then_some(asked));
    if let Some(line) = after {
        fs::write(root.join(RECORD), line)?;
    }
    Ok(refused.map_or_else(|| step(0, ""), |text| step(APT_FAILURE, &text)))
}


/// A removal by dpkg. A refused one leaves the package and asks for its removal, except when the lock was held.
fn remove(root: &Path) -> io::Result<StepResult> {
    copy_if_present(&root.join(OTHERS_RESTORED), &root.join(OTHERS))?;
    let refused = text_of(root.join(REMOVAL_REFUSED));
    let left = match &refused {
        None => "un ||\n".to_owned(),
        Some(text) if text.contains("lock was locked") => text_or_empty(root.join(RECORD)),
        Some(_) => reselect(root, 'r'),
    };
    fs::write(root.join(RECORD), text_of(root.join(RECORD_RESTORED)).unwrap_or(left))?;
    Ok(refused.map_or_else(|| step(0, "Removing\n"), |text| step(1, &text)))
}


/// The record with another selection.
fn reselect(root: &Path, letter: char) -> String {
    let rest: String = text_or_empty(root.join(RECORD)).chars().skip(1).collect();
    format!("{letter}{rest}")
}


fn apt_mark(root: &Path) -> io::Result<StepResult> {
    if !root.join(MARK_STAYS).exists() {
        fs::write(root.join(RECORD), reselect(root, 'i'))?;
    }
    Ok(step(0, "Selected\n"))
}


/// The record of the package with its name in the place of its version.
fn named_record(root: &Path, package: &str) -> String {
    text_or_empty(root.join(RECORD))
        .lines()
        .map(|line| match line.split('|').collect::<Vec<_>>().as_slice() {
            [state, _version, architecture] => format!("{state}|{package}|{architecture}\n"),
            _ => format!("{line}\n"),
        })
        .collect()
}


fn dpkg_records(root: &Path, words: &[String], last: &str) -> StepResult {
    if !words.iter().any(|word| word.contains("Package}")) {
        record(root, last)
    } else if words.iter().any(|word| word == "--") {
        step(0, &named_record(root, last))
    } else {
        let others = text_or_empty(root.join(OTHERS));
        step(
            0,
            &format!("ii |base-files|amd64\n{}{others}", named_record(root, crate::deploy::PACKAGE)),
        )
    }
}


fn dpkg(root: &Path, words: &[String]) -> io::Result<StepResult> {
    let asked = |option: &str| words.iter().any(|word| word == option);
    if asked("--no-act") {
        Ok(text_of(root.join(REHEARSAL_REFUSED)).map_or_else(|| step(0, "Would remove or purge\n"), |text| step(1, &text)))
    } else if asked("--remove") {
        remove(root)
    } else {
        Ok(compare(words))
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
    copy_if_present(&root.join(STATE), &root.join(SEEN_STATE))?;
    copy_if_present(&root.join(AUDIT), &root.join(SEEN_AUDIT))?;
    copy_if_present(&root.join(EVENTS), &root.join(SEEN_LINE))?;
    copy_if_present(&root.join(OTHERS_AFTER), &root.join(OTHERS))?;
    meddle(root)?;
    let refused = text_of(root.join(REFUSED));
    let version = wanted.split_once('=').map(|(_name, version)| installed(version));
    let after = text_of(root.join(RECORD_AFTER)).or_else(|| version.filter(|_| refused.is_none()));
    if let Some(line) = after {
        fs::write(root.join(RECORD), line)?;
    }
    Ok(refused.map_or_else(|| step(0, &text_or_empty(root.join(PRINTED))), |text| step(APT_FAILURE, &text)))
}


fn words_of(spec: &DeploySpec) -> Vec<String> {
    spec.arguments.iter().map(|word| word.to_string_lossy().into_owned()).collect()
}


fn is_restore(words: &[String]) -> bool {
    words.iter().any(|word| word == "--allow-downgrades")
}


/// The fault of this reading alone when one is planted, else the one of every reading.
fn list_fault(root: &Path) -> String {
    let read = calls(root).iter().filter(|call| **call == list_call()).count();
    let alone = nth_list_fault(read);
    if root.join(&alone).exists() {
        alone
    } else {
        LIST_FAULT.to_owned()
    }
}


pub fn nth_list_fault(number: usize) -> String {
    format!("{LIST_FAULT}-{number}")
}


/// The fault file of a call: one program can fail for one of its actions only.
fn fault_of(spec: &DeploySpec) -> String {
    let root = spec.directory.as_path();
    let words = words_of(spec);
    let asked = |part: &str| words.iter().any(|word| word.contains(part));
    match (spec.program, words.first().map(String::as_str)) {
        (APT_GET_PATH, _) if is_restore(&words) => RESTORE_FAULT.to_owned(),
        (APT_CACHE_PATH, Some("policy")) => fault_file("policy"),
        (SYSTEMCTL_PATH, Some("show")) => fault_file("show"),
        (DPKG_PATH, _) if asked("--no-act") => REHEARSAL_FAULT.to_owned(),
        (DPKG_PATH, _) if asked("--remove") => REMOVAL_FAULT.to_owned(),
        (DPKG_QUERY_PATH, _) if asked("Package}") && words.iter().any(|word| word == "--") => LETTERS_FAULT.to_owned(),
        (DPKG_QUERY_PATH, _) if asked("Package}") => list_fault(root),
        (program, _) => fault_file(program),
    }
}


fn answer(spec: &DeploySpec) -> io::Result<StepResult> {
    let root = spec.directory.as_path();
    let words = words_of(spec);
    let action = words.first().map_or("", String::as_str);
    let last = words.last().cloned().into_iter().collect::<String>();
    match spec.program {
        APT_CACHE_PATH if action == "policy" => Ok(step(0, &text_of(root.join(POLICY)).unwrap_or_else(|| policy_text(&last, &[])))),
        APT_CACHE_PATH => Ok(listing(root, &last)),
        DPKG_QUERY_PATH => Ok(dpkg_records(root, &words, &last)),
        DPKG_PATH => dpkg(root, &words),
        APT_MARK_PATH => apt_mark(root),
        SYSTEMCTL_PATH if action == "show" => restarts(root),
        SYSTEMCTL_PATH => Ok(service(root)),
        APT_GET_PATH if is_restore(&words) => restore(root, &last),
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
    match text_of(root.join(fault_of(spec))) {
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


pub fn policy_call(package: &str) -> String {
    format!(r#"/usr/bin/apt-cache ["policy", "--", "{package}"] {ENVIRONMENT_TEXT} Probe(1048576) 30s"#)
}


pub fn compare_call(recorded: &str, commanded: &str) -> String {
    format!(r#"/usr/bin/dpkg ["--compare-versions", "{recorded}", "eq", "{commanded}"] {ENVIRONMENT_TEXT} Probe(65536) 30s"#)
}


pub fn restarts_call(unit: &str) -> String {
    format!(r#"/usr/bin/systemctl ["show", "-p", "NRestarts", "--", "{unit}"] {ENVIRONMENT_TEXT} Probe(65536) 30s"#)
}


const COMMON_OPTIONS: &str = r#""-o", "DPkg::Lock::Timeout=120", "-o", "Dpkg::Use-Pty=0", "-o", "APT::Cmd::Pattern-Only=true""#;


const INSTALL_WORDS: &str = r#""install", "-y", "--no-install-recommends", "--no-remove", "-o", "Dpkg::Options::=--force-confold""#;


pub fn install_call(wanted: &str) -> String {
    format!(r#"/usr/bin/apt-get [{INSTALL_WORDS}, {COMMON_OPTIONS}, "--", "{wanted}"] {ENVIRONMENT_TEXT} Mutating(65536) 900s"#)
}


pub fn restore_call(wanted: &str) -> String {
    let words = format!(r#"[{INSTALL_WORDS}, "--allow-downgrades", {COMMON_OPTIONS}, "--", "{wanted}"]"#);
    format!("/usr/bin/apt-get {words} {ENVIRONMENT_TEXT} Mutating(65536) 900s")
}


pub fn rehearsal_call(package: &str) -> String {
    format!(r#"/usr/bin/dpkg ["--no-force-depends", "--no-act", "--remove", "--", "{package}"] {ENVIRONMENT_TEXT} Mutating(65536) 900s"#)
}


pub fn remove_call(package: &str) -> String {
    format!(r#"/usr/bin/dpkg ["--no-force-depends", "--remove", "--", "{package}"] {ENVIRONMENT_TEXT} Mutating(65536) 900s"#)
}


pub fn mark_call(package: &str) -> String {
    format!(r#"/usr/bin/apt-mark ["install", "-o", "APT::Cmd::Pattern-Only=true", "--", "{package}"] {ENVIRONMENT_TEXT} Mutating(65536) 30s"#)
}


const NAMED_FORMAT: &str = "-f=${db:Status-Abbrev}|${Package}|${Architecture}\\n";


pub fn letters_call(package: &str) -> String {
    format!(r#"/usr/bin/dpkg-query ["-W", "{NAMED_FORMAT}", "--", "{package}"] {ENVIRONMENT_TEXT} Probe(4113534) 30s"#)
}


pub fn list_call() -> String {
    format!(r#"/usr/bin/dpkg-query ["-W", "{NAMED_FORMAT}"] {ENVIRONMENT_TEXT} Probe(4113534) 30s"#)
}


pub fn service_call(unit: &str) -> String {
    format!(r#"/usr/bin/systemctl ["is-active", "--", "{unit}"] {ENVIRONMENT_TEXT} Probe(65536) 30s"#)
}


pub fn calls(root: &Path) -> Vec<String> {
    text_or_empty(root.join(CALLS)).lines().map(str::to_owned).collect()
}
