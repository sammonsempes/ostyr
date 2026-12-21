//! Usage: `suricata_rounds <work-dir> <eve-path> <rounds> <max-events-per-round> <spool-share-bytes>`. Runs Suricata rounds as the agent does, with the real cursor store, and prints each round's counts. Unix only.
#[cfg(unix)]
use agent_channel::blocking::spawn_named;
#[cfg(unix)]
use agent_linux::cursor::open_state_dir;
#[cfg(unix)]
use agent_linux::model::{SuricataEnv, SuricataHeld, SuricataSettings};
#[cfg(unix)]
use agent_linux::suricata::{store_cursor, suricata_round};
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::io::{stdout, Write};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;


#[cfg(unix)]
const LINE_LIMIT: usize = 1_000_000;


#[cfg(unix)]
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [work_text, eve, rounds, events, share] => run(work_text, eve, rounds.parse()?, events.parse()?, share.parse()?),
        _ => Err("usage: suricata_rounds <work-dir> <eve-path> <rounds> <max-events-per-round> <spool-share-bytes>".into()),
    }
}


#[cfg(unix)]
fn run(work_text: &str, eve: &str, rounds: u64, events: u64, cap: u64) -> Result<(), Box<dyn Error>> {
    let work = PathBuf::from(work_text);
    let settings = SuricataSettings {
        enabled: true,
        eve_path: PathBuf::from(eve),
        max_events_per_round: events,
        ..SuricataSettings::default()
    };
    let env = SuricataEnv {
        spool: work.join("spool"),
        sending: work.join("spool.sending"),
        cursor_file: work.join("cursor.suricata-cursor"),
        state: Arc::new(open_state_dir(&work.join("cursor"))?),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: None,
        store: store_cursor,
    };
    (0..rounds).try_fold(None::<SuricataHeld>, |held, number| -> Result<Option<SuricataHeld>, Box<dyn Error>> {
        let round = suricata_round(&env, &settings, cap, held)?;
        writeln!(stdout(), "round {number} {:?}", round.counts)?;
        Ok(round.held)
    })?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
