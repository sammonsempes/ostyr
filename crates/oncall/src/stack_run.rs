//! One run of `ostyr-stack-watch`: settings, state, uptime, Docker, disks, files, end dates, judge, store the clocks, send, store the result, restart NATS.

use crate::error::{StackError, TransportError};
use crate::limits::{MAX_UPTIME_BYTES, SEND_WAIT_MAX_SECONDS, SEND_WAIT_SECONDS, WATCH_SEND_TIMEOUT_MILLIS};
use crate::model::{Channel, ChannelKind, Message};
use crate::secret::read_secret;
use crate::settings::TransportSettings;
use crate::stack_bus::{act_on_bus, bus_disk, choose_act, next_bus, planned_bus, read_events};
use crate::stack_disks::read_disks;
use crate::stack_docker::read_docker;
use crate::stack_ends::{judge_ends, mark_ends, read_ends};
use crate::stack_files::read_files;
use crate::stack_judge::{judge, mark_sent};
use crate::stack_message::{journal_line, message};
use crate::stack_model::{BusAct, BusState, DueEnd, Judged, JudgedEnds, Notice, StackSettings, StackState, StackView, Tools};
use crate::stack_read::is_digits;
use crate::stack_settings::{changed_fields, read_watch_settings};
use crate::stack_state::{read_state, store_state};
use crate::stack_words::end_text;
use crate::transport::discord_secret_parts;
use crate::types::{SendFn, WallFn};
use alert_meanings::model::Language;
use core_config::parse::read_bytes_capped;
use std::collections::BTreeMap;
use std::io::stderr;
use std::path::Path;
use tracing::{error, info, warn, Subscriber};


pub const WATCH_USAGE: &str = "usage: ostyr-stack-watch <settings.yaml> <state.json> <webhook-dir>";


/// Its first number has the life of `/run`, and a change of the clock does not move it.
pub const UPTIME_FILE: &str = "/proc/uptime";


pub const WATCH_TENANT: &str = "default";


pub const WEBHOOK_FILE: &str = "discord";


pub const WATCH_TARGET: &str = "https://discord.com/api/webhooks";


/// The run is complete, whatever it found.
pub const EXIT_COMPLETE: u8 = 0;


pub const EXIT_FAILED: u8 = 1;


/// The webhook is empty or malformed: nobody is told.
pub const EXIT_NO_WEBHOOK: u8 = 3;


/// A message is due and did not leave in this run.
pub const EXIT_NOT_SENT: u8 = 4;


pub fn read_uptime(path: &Path) -> Result<u64, StackError> {
    let bytes = read_bytes_capped(path, MAX_UPTIME_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|_refused| StackError::Uptime)?;
    text.split_once('.')
        .filter(|(seconds, _)| is_digits(seconds))
        .and_then(|(seconds, _)| seconds.parse().ok())
        .ok_or(StackError::Uptime)
}


pub fn watch_channel() -> Channel {
    Channel {
        name: String::from("stack-watch"),
        tenant: String::from(WATCH_TENANT),
        kind: ChannelKind::Discord,
        target: String::from(WATCH_TARGET),
        secret_file: Some(String::from(WEBHOOK_FILE)),
    }
}


pub fn watch_transport(webhook_dir: &str, settings: &StackSettings) -> TransportSettings {
    TransportSettings {
        timeout_millis: WATCH_SEND_TIMEOUT_MILLIS,
        ca_file: settings.ca_file.clone(),
        secret_dirs: BTreeMap::from([(String::from(WATCH_TENANT), webhook_dir.to_string())]),
        smtp: None,
    }
}


/// Read at every run, so an emptied webhook is known before a message is due; the send reads and checks the file again.
pub fn check_webhook(transport: &TransportSettings) -> Result<(), TransportError> {
    let secret = read_secret(transport, WATCH_TENANT, WEBHOOK_FILE)?;
    discord_secret_parts(secret.as_str()).map(|_parts| ()).ok_or(TransportError::SecretFormat)
}


/// After one try the next run may send; then the waits grow, so an unrecorded delivery is not repeated every minute.
pub fn may_try(state: &StackState, now: u64) -> bool {
    let wait = SEND_WAIT_SECONDS.get(state.send_tries).copied().unwrap_or(SEND_WAIT_MAX_SECONDS);
    now.saturating_sub(state.last_try) >= wait
}


/// The settings of this run and those to store: a refused file leaves the last accepted ones, or the defaults when there are none.
pub fn choose_settings(read: Result<StackSettings, StackError>, last: Option<&StackSettings>) -> (StackSettings, Option<StackSettings>) {
    let before = last.map_or_else(StackSettings::default, Clone::clone);
    match read {
        Ok(settings) => {
            let changed = changed_fields(&before, &settings).join(", ");
            if !changed.is_empty() {
                info!("settings accepted, changed: {changed}");
            }
            (settings.clone(), Some(settings))
        }
        Err(refused) => {
            warn!("the settings file is refused, the last accepted settings are used: {refused}");
            (before, last.cloned())
        }
    }
}


/// The clocks to store before the send; a try is counted there, so a delivery that is never recorded still slows the next one.
pub fn clocks_of(
    state: &StackState,
    judged: &Judged,
    ends: &JudgedEnds,
    accepted: Option<StackSettings>,
    bus: Option<BusState>,
    trying: bool,
    now: u64,
) -> StackState {
    StackState {
        records: judged.records.clone(),
        accepted,
        started_sent: state.started_sent,
        send_tries: state.send_tries.saturating_add(usize::from(trying)),
        last_try: if trying { now } else { state.last_try },
        bus,
        ends: ends.records.clone(),
    }
}


/// The result to store after a send that succeeded.
pub fn sent_state(clocks: &StackState, judged: &Judged, shown: &[DueEnd], now: u64) -> StackState {
    StackState {
        records: mark_sent(&clocks.records, judged, now),
        accepted: clocks.accepted.clone(),
        started_sent: true,
        send_tries: 0,
        last_try: 0,
        bus: clocks.bus.clone(),
        ends: mark_ends(&clocks.ends, shown),
    }
}


pub fn no_webhook() -> u8 {
    error!("no usable Discord webhook: nobody is told");
    EXIT_NO_WEBHOOK
}


/// The exit code of a send, once a success is stored.
pub fn settle_send(outcome: Result<(), TransportError>, state_path: &Path, result: &StackState) -> Result<u8, StackError> {
    match outcome {
        Ok(()) => store_state(state_path, result).map(|()| EXIT_COMPLETE),
        Err(TransportError::SecretFormat) => Ok(no_webhook()),
        Err(failure) => {
            warn!("the message was not sent: {failure}");
            Ok(EXIT_NOT_SENT)
        }
    }
}


/// Sends the due message; with the exit code, the state this leaves (`result` when it was sent), on which the end of a restart is stored.
pub fn tell(
    transport: &TransportSettings,
    text: &Message,
    send: SendFn,
    state_path: &Path,
    clocks: StackState,
    result: StackState,
) -> (Result<u8, StackError>, StackState) {
    let outcome = send(transport, &watch_channel(), text);
    let left = if outcome.is_ok() { result } else { clocks };
    (settle_send(outcome, state_path, &left), left)
}


pub fn waiting(due: Option<&Notice>) -> u8 {
    if due.is_some() {
        warn!("a message is due and waits for its next try");
        EXIT_NOT_SENT
    } else {
        EXIT_COMPLETE
    }
}


/// `clock` is the uptime file, for every time of the watch but the age of a file and the end dates, which are on the wall clock.
pub fn run_watch(
    settings_path: &Path,
    state_path: &Path,
    webhook_dir: &str,
    tools: &Tools,
    clock: &Path,
    wall: WallFn,
    send: SendFn,
) -> Result<u8, StackError> {
    let read = read_watch_settings(settings_path);
    let settings_refused = read.is_err();
    let state = read_state(state_path);
    let now = read_uptime(clock)?;
    let (settings, accepted) = choose_settings(read, state.accepted.as_ref());
    let docker = read_docker(tools);
    let disks = read_disks(&settings.disks, tools.free_space);
    let disk = bus_disk(&settings, &disks).cloned();
    let bus = disk.as_ref().map(|seen| next_bus(state.bus.as_ref(), seen.free.ok(), now));
    let act = bus.as_ref().map_or(BusAct::Unarmed, |kept| choose_act(kept, docker.as_ref(), now));
    let events = bus.as_ref().map(|kept| read_events(kept, docker.as_ref()));
    let view = StackView {
        docker,
        settings_refused,
        disks,
        events,
        files: read_files(&settings.files, wall()),
        ends: settings.ends_file.as_deref().map(read_ends),
    };
    let ends = view
        .ends
        .as_ref()
        .map_or_else(JudgedEnds::default, |seen| judge_ends(&state.ends, seen, wall()));
    let judged = judge(&state.records, &view, &settings, now);
    let due = message(&judged.problems, &judged.recovered, &ends.due, !state.started_sent, settings.language);
    let transport = watch_transport(webhook_dir, &settings);
    let webhook = check_webhook(&transport);
    let to_send = due.as_ref().filter(|_| webhook.is_ok() && may_try(&state, now));
    let planned = bus.map(|kept| planned_bus(kept, &act, now));
    let clocks = clocks_of(&state, &judged, &ends, accepted, planned, to_send.is_some(), now);
    store_state(state_path, &clocks)?;
    judged
        .problems
        .iter()
        .map(|problem| journal_line(problem, &view))
        .chain(ends.due.iter().map(|end| end_text(end, Language::English)))
        .for_each(|line| warn!("{line}"));
    let (told, left) = match (webhook, to_send) {
        (Err(TransportError::SecretFormat), _) => (Ok(no_webhook()), clocks),
        (Err(refused), _) => (Err(StackError::Webhook(refused)), clocks),
        (Ok(()), None) => (Ok(waiting(due.as_ref())), clocks),
        (Ok(()), Some(notice)) => {
            let shown: Vec<DueEnd> = ends.due.iter().take(notice.ends).cloned().collect();
            let result = sent_state(&clocks, &judged, &shown, now);
            tell(&transport, &notice.message, send, state_path, clocks, result)
        }
    };
    let stored = act_on_bus(&act, disk.as_ref(), tools, state_path, left);
    told.map(|code| if stored { code } else { EXIT_FAILED })
}


/// The log of the program; a line that cannot be written is dropped, because the default prints an error there and panics before the send.
pub fn watch_log() -> impl Subscriber + Send + Sync {
    tracing_subscriber::fmt()
        .with_writer(stderr)
        .with_ansi(false)
        .log_internal_errors(false)
        .finish()
}


/// What `main` calls: the exit code of one run, its failure logged.
pub fn watch(arguments: &[String], tools: &Tools, clock: &Path, wall: WallFn, send: SendFn) -> u8 {
    match arguments {
        [settings, state, webhook_dir] => {
            run_watch(Path::new(settings), Path::new(state), webhook_dir, tools, clock, wall, send).unwrap_or_else(|failure| {
                error!("the run failed: {failure}");
                EXIT_FAILED
            })
        }
        _ => {
            error!("{WATCH_USAGE}");
            EXIT_FAILED
        }
    }
}
