//! Usage: `docker_names <work-dir> [containers-dir]`. Runs one Docker log round as the agent does and prints the spool lines and the counts. Unix only.
#[cfg(unix)]
use agent_channel::blocking::spawn_named;
#[cfg(unix)]
use agent_linux::cursor::open_state_dir;
#[cfg(unix)]
use agent_linux::docker_logs::{docker_round, store_cursor};
#[cfg(unix)]
use agent_linux::docker_names::read_names;
#[cfg(unix)]
use agent_linux::model::{DockerEnv, DockerLogsSettings};
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{stdout, Write};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;


#[cfg(unix)]
const SPOOL_CAP: u64 = 100_000_000;


#[cfg(unix)]
const LINE_LIMIT: usize = 1_000_000;


#[cfg(unix)]
fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let work = PathBuf::from(arguments.next().ok_or("usage: docker_names <work-dir> [containers-dir]")?);
    let defaults = DockerLogsSettings::default();
    let settings = DockerLogsSettings {
        enabled: true,
        containers_dir: arguments.next().map_or(defaults.containers_dir.clone(), PathBuf::from),
        ..defaults
    };
    let env = DockerEnv {
        spool: work.join("spool"),
        sending: work.join("spool.sending"),
        cursor_file: work.join("cursor.docker-cursor"),
        state: Arc::new(open_state_dir(&work.join("cursor"))?),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: None,
        store: store_cursor,
        read_names,
    };
    let round = docker_round(&env, &settings, SPOOL_CAP, None)?;
    writeln!(stdout(), "{}", fs::read_to_string(&env.spool)?)?;
    writeln!(stdout(), "{:?}", round.counts)?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
