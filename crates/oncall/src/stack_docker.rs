//! Runs the Docker client, as root on the Docker host: the reading of the containers, and the commands of `stack_bus`.

use crate::error::StackError;
use crate::limits::{DOCKER_KILL_AFTER_SECONDS, DOCKER_LIMIT_SECONDS, MAX_CONTAINERS, MAX_DOCKER_BYTES, RESTART_LIMIT_SECONDS};
use crate::stack_disks::free_space;
use crate::stack_model::{Parsed, Tools};
use crate::stack_read::{is_container_id, parse_containers};
use std::io::{Error as IoError, Read, Result as IoResult};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use tracing::{info, warn};


pub const TIMEOUT_PROGRAM: &str = "/usr/bin/timeout";


pub const DOCKER_PROGRAM: &str = "/usr/bin/docker";


/// Before every command: without it a context of root's own Docker settings chooses the daemon.
pub const HOST_ARGUMENTS: [&str; 2] = ["--host", "unix:///var/run/docker.sock"];


pub const LIST_ARGUMENTS: [&str; 8] = [
    "ps",
    "--all",
    "--no-trunc",
    "--quiet",
    "--filter",
    "label=com.docker.compose.project=ostyr",
    "--filter",
    "label=com.docker.compose.oneoff=False",
];


/// `.ID`, never `.Id`: with it a container without a health check fails the whole read.
pub const INSPECT_TEMPLATE: &str = concat!(
    "{{.ID}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.State.ExitCode}} {{.RestartCount}} ",
    "{{or .HostConfig.RestartPolicy.Name \"no\"}} {{index .Config.Labels \"com.docker.compose.service\"}}"
);


pub const INSPECT_ARGUMENTS: [&str; 5] = ["inspect", "--type", "container", "--format", INSPECT_TEMPLATE];


pub fn production_tools() -> Tools {
    Tools {
        timeout: PathBuf::from(TIMEOUT_PROGRAM),
        docker: PathBuf::from(DOCKER_PROGRAM),
        limit_seconds: DOCKER_LIMIT_SECONDS,
        restart_limit_seconds: RESTART_LIMIT_SECONDS,
        kill_after_seconds: DOCKER_KILL_AFTER_SECONDS,
        free_space,
    }
}


/// The output up to one byte past the cap; the pipe is closed before the wait, so a talkative child ends.
pub fn run_capped(command: &mut Command) -> IoResult<(ExitStatus, Vec<u8>)> {
    let mut child = command.spawn()?;
    let pipe = child.stdout.take().ok_or_else(|| IoError::other("no pipe"));
    let mut bytes = Vec::new();
    let read = pipe.and_then(|output| output.take(MAX_DOCKER_BYTES + 1).read_to_end(&mut bytes));
    let status = child.wait()?;
    read.map(|_count| (status, bytes))
}


pub fn exit_failure(status: ExitStatus) -> StackError {
    status.code().map_or(StackError::Killed, |code| StackError::Exit { code })
}


/// One Docker command of at most `limit_seconds`: no environment, no input, nothing kept of its error text.
pub fn run_docker(tools: &Tools, limit_seconds: u64, arguments: &[&str]) -> Result<String, StackError> {
    let mut command = Command::new(&tools.timeout);
    command
        .arg(format!("--kill-after={}", tools.kill_after_seconds))
        .arg(limit_seconds.to_string())
        .arg(&tools.docker)
        .args(HOST_ARGUMENTS)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (status, bytes) = run_capped(&mut command).map_err(StackError::Run)?;
    if bytes.len() as u64 > MAX_DOCKER_BYTES {
        Err(StackError::Output { max: MAX_DOCKER_BYTES })
    } else if status.success() {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        Err(exit_failure(status))
    }
}


pub fn container_ids(text: &str) -> Result<Vec<String>, StackError> {
    let ids: Vec<String> = text.split_terminator('\n').map(str::to_string).collect();
    if ids.len() <= MAX_CONTAINERS && ids.iter().all(|id| is_container_id(id)) {
        Ok(ids)
    } else {
        Err(StackError::Ids { max: MAX_CONTAINERS })
    }
}


pub fn read_once(tools: &Tools) -> Result<Parsed, StackError> {
    let ids = container_ids(&run_docker(tools, tools.limit_seconds, &LIST_ARGUMENTS)?)?;
    let text = if ids.is_empty() {
        String::new()
    } else {
        let arguments: Vec<&str> = INSPECT_ARGUMENTS.into_iter().chain(ids.iter().map(String::as_str)).collect();
        run_docker(tools, tools.limit_seconds, &arguments)?
    };
    Ok(parse_containers(&text, &ids))
}


/// A container can go away between the two commands, so the pair is run once more; `None` after a second failure.
pub fn read_docker(tools: &Tools) -> Option<Parsed> {
    let read = read_once(tools).or_else(|failure| {
        info!(%failure, "the containers are read again");
        read_once(tools)
    });
    match read {
        Ok(parsed) => Some(parsed),
        Err(failure) => {
            warn!(%failure, "the state of the containers cannot be read");
            None
        }
    }
}
