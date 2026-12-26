//! After a full disk NATS stores no event again by itself: it is restarted once, when the disk has room.

use crate::limits::{DISK_FULL_BYTES, DISK_ROOM_BYTES, RESTART_WAIT_SECONDS, ROOM_SECONDS};
use crate::stack_docker::run_docker;
use crate::stack_judge::reached;
use crate::stack_model::{BusAct, BusCommand, BusState, Container, ContainerState, DiskView, EventsView, Parsed, StackSettings, StackState, Tools};
use crate::stack_state::store_state;
use std::path::Path;
use tracing::{error, info, warn};


pub const BUS_SERVICE: &str = "nats";


pub const NO_ROOM: &str = "the disk was full and has no room yet: nats is not restarted";


pub const ROOM_TOO_SHORT: &str = "the disk has had room for less than 180 s: nats is not restarted yet";


pub const TRIED_LATELY: &str = "the last restart of nats was tried less than 600 s ago: it waits";


pub const CONTAINERS_UNREAD: &str = "the containers cannot be read: nats is not restarted";


pub const NOT_ONE_RUNNING: &str = "nats is not one running container: nothing is done";


pub const FULL_AGAIN: &str = "the disk filled up again: nothing is done";


/// 20 s before the kill: NATS ends in 0.4 s, a frozen one never does.
pub const RESTART: BusCommand = BusCommand {
    arguments: &["restart", "-t", "20"],
    begun: "the disk was full: nats is restarted",
    ended: "nats was restarted",
    failed: "nats could not be restarted",
};


pub const START: BusCommand = BusCommand {
    arguments: &["start"],
    begun: "nats is stopped after a failed restart: it is started",
    ended: "nats was started",
    failed: "nats could not be started",
};


/// The disk that the setting names, as this run read it; `None` without the setting.
pub fn bus_disk<'disk>(settings: &StackSettings, disks: &'disk [DiskView]) -> Option<&'disk DiskView> {
    settings
        .restart_nats_after_full_disk
        .as_ref()
        .and_then(|name| disks.iter().find(|disk| disk.name == *name))
}


pub fn has_room(free: Option<u64>) -> bool {
    free.is_some_and(|bytes| bytes >= DISK_ROOM_BYTES)
}


/// The clocks of this run; an unread disk is neither full nor with room.
pub fn next_bus(before: Option<&BusState>, free: Option<u64>, now: u64) -> BusState {
    let kept = before.map_or_else(BusState::default, Clone::clone);
    let armed = kept.armed || free.is_some_and(|bytes| bytes < DISK_FULL_BYTES);
    BusState {
        armed,
        room_since: (armed && has_room(free)).then(|| kept.room_since.unwrap_or(now)),
        ..kept
    }
}


pub fn bus_containers(docker: &Parsed) -> Vec<&Container> {
    docker.containers.iter().filter(|container| container.service == BUS_SERVICE).collect()
}


/// The container that a failed restart left stopped, only when it is alone: a refused line may be the new one of an upgrade.
pub fn stopped_by_try<'line>(bus: &BusState, docker: &'line Parsed) -> Option<&'line Container> {
    let listed = bus_containers(docker);
    listed
        .first()
        .copied()
        .filter(|first| listed.len() == 1 && docker.refused == 0 && first.state == ContainerState::Exited && bus.tried.as_ref() == Some(&first.id))
}


pub fn only_running(docker: &Parsed) -> Option<&Container> {
    let running: Vec<&Container> = bus_containers(docker)
        .into_iter()
        .filter(|container| container.state == ContainerState::Running)
        .collect();
    match running.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}


pub fn read_events(bus: &BusState, docker: Option<&Parsed>) -> EventsView {
    if !bus.armed {
        EventsView::Stored
    } else if docker.is_some_and(|parsed| stopped_by_try(bus, parsed).is_some()) {
        EventsView::BusStopped
    } else {
        EventsView::MaybeLost
    }
}


/// At most one command; the id is always one that this run read, never the one of the state file.
pub fn choose_act(bus: &BusState, docker: Option<&Parsed>, now: u64) -> BusAct {
    let stopped = docker.and_then(|parsed| stopped_by_try(bus, parsed));
    if !bus.armed {
        BusAct::Unarmed
    } else if bus.room_since.is_none() {
        BusAct::Wait(NO_ROOM)
    } else if let Some(container) = stopped {
        BusAct::Start(container.id.clone())
    } else if !reached(bus.room_since, ROOM_SECONDS, now) {
        BusAct::Wait(ROOM_TOO_SHORT)
    } else if bus.last_restart.is_some() && !reached(bus.last_restart, RESTART_WAIT_SECONDS, now) {
        BusAct::Wait(TRIED_LATELY)
    } else {
        docker.map_or(BusAct::Wait(CONTAINERS_UNREAD), |parsed| {
            only_running(parsed).map_or(BusAct::Wait(NOT_ONE_RUNNING), |container| BusAct::Restart(container.id.clone()))
        })
    }
}


/// Stored before the command: a restart that is cut still holds back the next one, and its container can be started.
pub fn planned_bus(bus: BusState, act: &BusAct, now: u64) -> BusState {
    match act {
        BusAct::Restart(id) => BusState {
            last_restart: Some(now),
            tried: Some(id.clone()),
            ..bus
        },
        BusAct::Unarmed | BusAct::Wait(_) | BusAct::Start(_) => bus,
    }
}


/// After exit 0; `last_restart` stays, or a disk that swings would beat the 600 s.
pub fn settled_bus(bus: BusState) -> BusState {
    BusState {
        last_restart: bus.last_restart,
        ..BusState::default()
    }
}


/// False only when the command ended with 0 and that could not be stored.
pub fn run_on_bus(command: &BusCommand, id: &str, tools: &Tools, state_path: &Path, left: StackState) -> bool {
    warn!("{}", command.begun);
    let arguments: Vec<&str> = command.arguments.iter().copied().chain([id]).collect();
    match run_docker(tools, tools.restart_limit_seconds, &arguments) {
        Ok(_printed) => {
            info!("{}", command.ended);
            let settled = StackState {
                bus: left.bus.map(settled_bus),
                ..left
            };
            store_state(state_path, &settled)
                .inspect_err(|failure| error!("the run failed: {failure}"))
                .is_ok()
        }
        Err(failure) => {
            warn!("{}: {failure}", command.failed);
            true
        }
    }
}


/// The disk is read again just before the command: a restart on a full disk stops NATS for good.
pub fn act_on_bus(act: &BusAct, disk: Option<&DiskView>, tools: &Tools, state_path: &Path, left: StackState) -> bool {
    let chosen = match act {
        BusAct::Unarmed => None,
        BusAct::Wait(reason) => {
            warn!("{reason}");
            None
        }
        BusAct::Restart(id) => Some((&RESTART, id)),
        BusAct::Start(id) => Some((&START, id)),
    };
    let free = chosen.and(disk).and_then(|seen| (tools.free_space)(Path::new(&seen.path)).ok());
    match chosen {
        None => true,
        Some((command, id)) if has_room(free) => run_on_bus(command, id, tools, state_path, left),
        Some(_) => {
            warn!("{FULL_AGAIN}");
            true
        }
    }
}
