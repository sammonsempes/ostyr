use super::{
    at, bodies, containers, disk_list, id, is_accepted, last_body, line, logged, path_of, put, record, sent, started, state, store_state, text_of,
    tick, Host, BOOT, COMPLETE, EXECUTABLES, FAILED, MARKER, MAX_FREE, MIN_FREE, NOT_SENT, NO_WEBHOOK, REPEAT_AFTER, SETTINGS, SETTLED_AFTER,
    SHORT_LIMIT, TICK, UNHEALTHY_AFTER,
};
use crate::private::write_private;
use crate::types::TestResult;
use oncall::stack_bus::{
    choose_act, next_bus, planned_bus, settled_bus, CONTAINERS_UNREAD, FULL_AGAIN, NOT_ONE_RUNNING, NO_ROOM, ROOM_TOO_SHORT, TRIED_LATELY,
};
use oncall::stack_model::{BusAct, BusState, Parsed, StackState};
use oncall::stack_read::parse_containers;
use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use tracing::Level;


const FULL: u64 = 2_147_483_648;


const ROOM: u64 = 3_221_225_472;


const ROOM_LASTS: u64 = 180;


const BETWEEN_RESTARTS: u64 = 600;


const HOUR: u64 = 3_600;


const MOST_IN_AN_HOUR: usize = 6;


/// One minute low, then four minutes of room.
const SLOW_SWING: u64 = 5;


/// One minute low, then one of room.
const FAST_SWING: u64 = 2;


const WEB: usize = 1;


const NATS: usize = 2;


const OTHER: usize = 3;


/// The first run that finds room, one tick after the run that armed.
const ROOMY: u64 = BOOT + TICK;


const DUE: u64 = ROOMY + ROOM_LASTS;


const DOCKER_TEXT: &str = "DOCKERTEXTMARKER";


const ON_HOST: &str = "--host unix:///var/run/docker.sock";


fn restart_of(number: usize) -> String {
    format!("{ON_HOST} restart -t 20 {}", id(number))
}


fn start_of(number: usize) -> String {
    format!("{ON_HOST} start {}", id(number))
}


fn nats(number: usize, state: &str) -> String {
    line(number, &format!("{state} none"), 0, "nats")
}


fn acts(host: &Host) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(text_of(host, "acts")?.lines().map(str::to_string).collect())
}


fn free(host: &Host, bytes: u64) -> TestResult {
    put(host, "volume", bytes.to_string())
}


fn bus_settings(host: &Host, extra: &str) -> String {
    format!("{SETTINGS}{extra}{}", disk_list(&[("data", &path_of(host, "volume"), MIN_FREE)]))
}


const SETTING: &str = "restart_nats_after_full_disk: data\n";


/// A started host with the setting and room on its disk.
fn watched(lines: &[String]) -> Result<Host, Box<dyn Error>> {
    let host = started(lines)?;
    put(&host, "settings.yaml", bus_settings(&host, SETTING))?;
    free(&host, MAX_FREE)?;
    Ok(host)
}


/// The disk was full at `BOOT` and has room from the next run on.
fn armed(lines: &[String]) -> Result<Host, Box<dyn Error>> {
    let host = watched(lines)?;
    free(&host, FULL - 1)?;
    assert_eq!(tick(&host, BOOT)?, COMPLETE);
    free(&host, ROOM)?;
    assert_eq!(tick(&host, ROOMY)?, COMPLETE);
    assert!(acts(&host)?.is_empty());
    Ok(host)
}


/// Full at `BOOT`, with room 180 s before the message is due: the message and the restart fall in one run.
fn armed_with_a_message() -> Result<Host, Box<dyn Error>> {
    let host = watched(&[nats(NATS, "running")])?;
    free(&host, FULL - 1)?;
    tick(&host, BOOT)?;
    free(&host, ROOM)?;
    tick(&host, BOOT + UNHEALTHY_AFTER - ROOM_LASTS)?;
    assert!(acts(&host)?.is_empty() && sent(&host)?.is_empty());
    Ok(host)
}


fn bus(host: &Host) -> Result<BusState, Box<dyn Error>> {
    Ok(state(host)?.bus.ok_or("no bus")?)
}


/// Runs every minute from `from` to `to`, both included.
fn minutes(host: &Host, from: u64, to: u64) -> TestResult {
    (0..=(to - from) / TICK).try_for_each(|minute| tick(host, from + minute * TICK).map(|_code| ()))
}


#[test]
fn nats_is_restarted_once_when_the_room_has_lasted_180_seconds() -> TestResult {
    let host = armed(&[nats(NATS, "running"), line(WEB, "running healthy", 0, "web")])?;
    let (code, early) = logged(Level::INFO, || tick(&host, DUE - 1))?;
    assert_eq!((code, early.lines().count()), (COMPLETE, 1));
    assert!(early.contains(" WARN ") && early.contains(ROOM_TOO_SHORT), "{early}");
    assert!(acts(&host)?.is_empty());
    let (done, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    assert_eq!((done, log.lines().count()), (COMPLETE, 1 + 1));
    assert!(
        log.contains("the disk was full: nats is restarted\n") && log.contains("nats was restarted\n"),
        "{log}"
    );
    let before: StackState = serde_json::from_str(&text_of(&host, "at-act")?)?;
    let planned = BusState {
        armed: true,
        room_since: Some(ROOMY),
        last_restart: Some(DUE),
        tried: Some(id(NATS)),
    };
    assert_eq!(before.bus, Some(planned));
    let ended = BusState {
        last_restart: Some(DUE),
        ..BusState::default()
    };
    assert_eq!(bus(&host)?, ended);
    let (_, quiet) = logged(Level::INFO, || minutes(&host, DUE + TICK, DUE + HOUR).map(|()| 0))?;
    assert_eq!(quiet, "");
    assert_eq!(acts(&host)?.len(), 1);
    assert!(sent(&host)?.is_empty());
    Ok(())
}


#[test]
fn two_gib_is_not_full_and_three_gib_is_room() -> TestResult {
    let host = watched(&[nats(NATS, "running")])?;
    free(&host, FULL)?;
    tick(&host, BOOT)?;
    assert!(!bus(&host)?.armed);
    free(&host, FULL - 1)?;
    tick(&host, BOOT)?;
    assert_eq!((bus(&host)?.armed, bus(&host)?.room_since), (true, None));
    free(&host, ROOM)?;
    tick(&host, BOOT + TICK)?;
    assert_eq!(bus(&host)?.room_since, Some(BOOT + TICK));
    free(&host, ROOM - 1)?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + TICK + TICK))?;
    assert!(log.contains(NO_ROOM), "{log}");
    assert_eq!((bus(&host)?.armed, bus(&host)?.room_since), (true, None));
    minutes(&host, BOOT + HOUR, BOOT + HOUR + BETWEEN_RESTARTS)?;
    assert!(acts(&host)?.is_empty());
    Ok(())
}


fn parsed(lines: &[String]) -> Parsed {
    let asked: Vec<String> = lines
        .iter()
        .filter_map(|text| text.split_once(' '))
        .map(|(first, _)| first.to_string())
        .collect();
    parse_containers(&lines.concat(), &asked)
}


/// The minutes of a day at which one container `nats` gets a command that works, for the free bytes of each minute.
fn acts_of_a_day(docker: Option<&Parsed>, first: BusState, bytes: impl Fn(u64) -> u64) -> Vec<u64> {
    (0..REPEAT_AFTER / TICK)
        .scan(first, |kept, minute| {
            let now = BOOT + minute * TICK;
            let clock = next_bus(Some(&*kept), Some(bytes(minute)), now);
            let act = choose_act(&clock, docker, now);
            let done = matches!(act, BusAct::Restart(_) | BusAct::Start(_));
            let planned = planned_bus(clock, &act, now);
            *kept = if done { settled_bus(planned) } else { planned };
            Some(done.then_some(now))
        })
        .flatten()
        .collect()
}


#[test]
fn a_disk_that_never_was_full_and_one_that_stays_full_give_no_restart_in_a_day() -> TestResult {
    let sick = [line(NATS, "running unhealthy", 0, "nats"), line(WEB, "running unhealthy", 0, "gateway")];
    let docker = parsed(&sick);
    assert!(acts_of_a_day(Some(&docker), BusState::default(), |_| FULL).is_empty());
    assert!(acts_of_a_day(Some(&docker), BusState::default(), |_| 0).is_empty());
    let host = watched(&sick)?;
    minutes(&host, BOOT, BOOT + BETWEEN_RESTARTS)?;
    assert!(acts(&host)?.is_empty() && !bus(&host)?.armed);
    free(&host, 0)?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + HOUR))?;
    assert!(log.contains(NO_ROOM), "{log}");
    assert!(acts(&host)?.is_empty());
    Ok(())
}


#[test]
fn a_disk_that_swings_gives_at_most_six_restarts_in_an_hour() -> TestResult {
    let docker = parsed(&[nats(NATS, "running")]);
    let fast = acts_of_a_day(Some(&docker), BusState::default(), |minute| {
        if minute % FAST_SWING == 0 {
            MIN_FREE
        } else {
            MAX_FREE
        }
    });
    assert!(fast.is_empty(), "{fast:?}");
    let slow = acts_of_a_day(Some(&docker), BusState::default(), |minute| {
        if minute % SLOW_SWING == 0 {
            MIN_FREE
        } else {
            MAX_FREE
        }
    });
    let most = slow
        .iter()
        .map(|start| slow.iter().filter(|now| (*start..*start + HOUR).contains(*now)).count())
        .max();
    assert_eq!(most, Some(MOST_IN_AN_HOUR));
    Ok(())
}


#[test]
fn a_restart_that_fails_with_nats_running_is_tried_again_after_600_seconds() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "restart", "1 running\n")?;
    let (code, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert_eq!(code, COMPLETE);
    assert!(
        log.contains("nats could not be restarted: a Docker command ended with exit code 1\n"),
        "{log}"
    );
    let left = BusState {
        armed: true,
        room_since: Some(ROOMY),
        last_restart: Some(DUE),
        tried: Some(id(NATS)),
    };
    assert_eq!(bus(&host)?, left);
    minutes(&host, DUE + TICK, DUE + BETWEEN_RESTARTS - TICK)?;
    let (_, waits) = logged(Level::INFO, || tick(&host, DUE + BETWEEN_RESTARTS - 1))?;
    assert!(waits.contains(TRIED_LATELY), "{waits}");
    assert_eq!(acts(&host)?.len(), 1);
    put(&host, "restart", "0 running\n")?;
    minutes(&host, DUE + BETWEEN_RESTARTS, DUE + HOUR)?;
    assert_eq!(acts(&host)?, [restart_of(NATS), restart_of(NATS)]);
    Ok(())
}


/// A restart was refused at `DUE` because the disk was full again: `nats` is stopped.
fn stopped_by_a_restart() -> Result<Host, Box<dyn Error>> {
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "restart", "1 exited\n")?;
    tick(&host, DUE)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    assert!(text_of(&host, "lines")?.contains(" exited "));
    put(&host, "acts", "")?;
    Ok(host)
}


#[test]
fn nats_stopped_by_a_failed_restart_is_started_as_soon_as_there_is_room() -> TestResult {
    let host = stopped_by_a_restart()?;
    put(&host, "start", "1 exited\n")?;
    free(&host, ROOM - 1)?;
    let (_, waits) = logged(Level::INFO, || tick(&host, DUE + TICK))?;
    assert!(waits.contains(NO_ROOM), "{waits}");
    minutes(&host, DUE + TICK + TICK, DUE + BETWEEN_RESTARTS + TICK)?;
    assert!(acts(&host)?.is_empty());
    free(&host, ROOM)?;
    let first = DUE + BETWEEN_RESTARTS + TICK + TICK;
    let (code, log) = logged(Level::INFO, || tick(&host, first))?;
    assert_eq!((code, acts(&host)?), (COMPLETE, vec![start_of(NATS)]));
    assert!(log.contains("nats is stopped after a failed restart: it is started\n"), "{log}");
    assert!(
        log.contains("nats could not be started: a Docker command ended with exit code 1\n"),
        "{log}"
    );
    assert_eq!(bus(&host)?.last_restart, Some(DUE));
    tick(&host, first + TICK)?;
    assert_eq!(acts(&host)?, [start_of(NATS), start_of(NATS)]);
    put(&host, "start", "0 running\n")?;
    let (_, cured) = logged(Level::INFO, || tick(&host, first + TICK + TICK))?;
    assert!(cured.contains("nats was started\n"), "{cured}");
    let ended = BusState {
        last_restart: Some(DUE),
        ..BusState::default()
    };
    assert_eq!(bus(&host)?, ended);
    containers(&host, &[nats(NATS, "exited")])?;
    minutes(&host, first + HOUR, first + HOUR + BETWEEN_RESTARTS)?;
    assert_eq!(acts(&host)?.len(), 1 + 1 + 1);
    Ok(())
}


#[test]
fn a_start_does_not_wait_for_the_180_and_the_600_seconds() -> TestResult {
    let host = stopped_by_a_restart()?;
    free(&host, 0)?;
    tick(&host, DUE + TICK)?;
    free(&host, ROOM)?;
    tick(&host, DUE + TICK + TICK)?;
    assert_eq!(acts(&host)?, [start_of(NATS)]);
    Ok(())
}


#[test]
fn a_nats_that_the_owner_stopped_is_never_started() -> TestResult {
    let tried = |number: Option<usize>| BusState {
        armed: true,
        tried: number.map(id),
        ..BusState::default()
    };
    let exited = parsed(&[nats(NATS, "exited")]);
    [None, Some(OTHER)].into_iter().try_for_each(|number| -> TestResult {
        assert!(acts_of_a_day(Some(&exited), tried(number), |_| MAX_FREE).is_empty());
        Ok(())
    })?;
    assert_eq!(acts_of_a_day(Some(&exited), tried(Some(NATS)), |_| MAX_FREE), [BOOT]);
    let host = armed(&[nats(NATS, "exited")])?;
    let (_, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert!(log.contains(NOT_ONE_RUNNING), "{log}");
    let restarted = armed(&[nats(NATS, "running")])?;
    tick(&restarted, DUE)?;
    containers(&restarted, &[nats(NATS, "exited")])?;
    free(&restarted, 0)?;
    tick(&restarted, DUE + TICK)?;
    free(&restarted, ROOM)?;
    minutes(&restarted, DUE + TICK + TICK, DUE + HOUR)?;
    assert_eq!(acts(&restarted)?, [restart_of(NATS)]);
    assert!(acts(&host)?.is_empty() && bus(&restarted)?.armed);
    Ok(())
}


#[test]
fn any_other_set_of_containers_gets_no_command() -> TestResult {
    let stopped = nats(NATS, "exited");
    let copied = format!("{} running none 0 0 unless-stopped nats\n", id(NATS));
    let sets = [
        vec![nats(NATS, "running"), nats(OTHER, "running")],
        vec![stopped.clone(), nats(OTHER, "created")],
        vec![nats(OTHER, "created"), stopped.clone()],
        vec![stopped.clone(), format!("{} unknown none 0 0 unless-stopped nats\n", id(OTHER))],
        vec![nats(NATS, "paused")],
        vec![nats(NATS, "restarting")],
        vec![nats(NATS, "running"), format!("{} running none 0 0 always x\n{copied}", id(OTHER))],
        vec![line(NATS, "running none", 0, "nats2")],
        Vec::new(),
    ];
    let kept = BusState {
        armed: true,
        room_since: Some(BOOT),
        last_restart: None,
        tried: Some(id(NATS)),
    };
    sets.iter().try_for_each(|lines| -> TestResult {
        let host = watched(lines)?;
        store_state(
            &at(&host, "run/state.json"),
            &StackState {
                bus: Some(kept.clone()),
                ..state(&host)?
            },
        )?;
        let (code, log) = logged(Level::INFO, || tick(&host, BOOT + HOUR))?;
        assert_eq!(code, COMPLETE);
        assert!(log.contains(NOT_ONE_RUNNING), "{lines:?}\n{log}");
        assert!(acts(&host)?.is_empty(), "{lines:?}");
        assert_eq!(bus(&host)?, kept);
        Ok(())
    })
}


#[test]
fn an_upgrade_beside_the_failed_container_gets_the_running_one_restarted() -> TestResult {
    let host = stopped_by_a_restart()?;
    put(&host, "restart", "0 running\n")?;
    containers(&host, &[nats(NATS, "exited"), nats(OTHER, "running")])?;
    minutes(&host, DUE + TICK, DUE + HOUR)?;
    assert_eq!(acts(&host)?, [restart_of(OTHER)]);
    Ok(())
}


#[test]
fn without_docker_nothing_is_done_and_the_disk_stays_remembered() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "mode", "down")?;
    let (_, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert!(log.contains(CONTAINERS_UNREAD), "{log}");
    assert!(acts(&host)?.is_empty() && bus(&host)?.armed);
    put(&host, "mode", "ok")?;
    tick(&host, DUE + TICK)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    Ok(())
}


#[test]
fn an_ignored_nats_is_restarted_too() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    let ignoring = bus_settings(&host, SETTING).replace("ignored: []", "ignored: [nats]");
    put(&host, "settings.yaml", ignoring)?;
    tick(&host, DUE)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    Ok(())
}


#[test]
fn no_command_runs_when_the_clocks_cannot_be_stored() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    let blocked = at(&host, "run/state.json.new");
    fs::create_dir(&blocked)?;
    assert_eq!(tick(&host, DUE)?, FAILED);
    assert!(acts(&host)?.is_empty());
    fs::remove_dir(&blocked)?;
    tick(&host, DUE + TICK)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    Ok(())
}


#[test]
fn a_run_that_ends_after_its_first_store_holds_the_next_restart_back() -> TestResult {
    let host = armed_with_a_message()?;
    let cut = BOOT + UNHEALTHY_AFTER;
    tick(&host, cut)?;
    let entry = sent(&host)?.pop().ok_or("nothing was sent")?;
    put(&host, "run/state.json", super::field(&entry, "state"))?;
    put(&host, "acts", "")?;
    assert_eq!((bus(&host)?.last_restart, bus(&host)?.tried), (Some(cut), Some(id(NATS))));
    minutes(&host, cut + TICK, cut + BETWEEN_RESTARTS - TICK)?;
    assert!(acts(&host)?.is_empty());
    tick(&host, cut + BETWEEN_RESTARTS)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    put(&host, "run/state.json", super::field(&entry, "state"))?;
    containers(&host, &[nats(NATS, "exited")])?;
    put(&host, "acts", "")?;
    tick(&host, cut + TICK)?;
    assert_eq!(acts(&host)?, [start_of(NATS)]);
    Ok(())
}


#[test]
fn nats_is_restarted_whatever_becomes_of_the_message() -> TestResult {
    let quiet = armed(&[nats(NATS, "running")])?;
    assert_eq!(tick(&quiet, DUE)?, COMPLETE);
    let empty = armed(&[nats(NATS, "running")])?;
    write_private(&at(&empty, "hook/discord"), "")?;
    assert_eq!(tick(&empty, DUE)?, NO_WEBHOOK);
    let absent = armed(&[nats(NATS, "running")])?;
    fs::remove_file(at(&absent, "hook/discord"))?;
    assert_eq!(tick(&absent, DUE)?, FAILED);
    let hosts = [quiet, empty, absent];
    hosts.iter().try_for_each(|host| -> TestResult {
        assert_eq!(acts(host)?, [restart_of(NATS)]);
        assert!(!bus(host)?.armed);
        Ok(())
    })?;
    let now = BOOT + UNHEALTHY_AFTER;
    let answers = [("limited", NOT_SENT), ("format", NO_WEBHOOK), ("block", FAILED), ("ok", COMPLETE)];
    answers.iter().try_for_each(|(answer, expected)| -> TestResult {
        let host = armed_with_a_message()?;
        put(&host, "answer", answer)?;
        assert_eq!(tick(&host, now)?, *expected, "{answer}");
        assert_eq!((acts(&host)?, sent(&host)?.len()), (vec![restart_of(NATS)], 1), "{answer}");
        let told = *expected == COMPLETE;
        let kept = (state(&host)?.send_tries, record(&host, "(events)")?.reported_at);
        assert_eq!(kept, (usize::from(!told), told.then_some(now)), "{answer}");
        Ok(())
    })?;
    let waiting = armed_with_a_message()?;
    let kept = StackState {
        send_tries: 1 + 1,
        last_try: now - 1,
        ..state(&waiting)?
    };
    store_state(&at(&waiting, "run/state.json"), &kept)?;
    assert_eq!(tick(&waiting, now)?, NOT_SENT);
    assert_eq!((acts(&waiting)?, sent(&waiting)?.len()), (vec![restart_of(NATS)], 0));
    Ok(())
}


#[test]
fn a_message_that_leaves_in_the_run_of_the_restart_is_not_sent_again() -> TestResult {
    let host = armed_with_a_message()?;
    let now = BOOT + UNHEALTHY_AFTER;
    assert_eq!(tick(&host, now)?, COMPLETE);
    assert_eq!((acts(&host)?.len(), sent(&host)?.len()), (1, 1));
    assert_eq!(record(&host, "(events)")?.reported_at, Some(now));
    assert_eq!(state(&host)?.send_tries, 0);
    minutes(&host, now + TICK, now + SETTLED_AFTER)?;
    assert_eq!(sent(&host)?.len(), 1);
    tick(&host, now + SETTLED_AFTER + TICK)?;
    minutes(&host, now + SETTLED_AFTER + TICK, now + SETTLED_AFTER + HOUR)?;
    assert_eq!(
        bodies(&host)?,
        [
            String::from("Events may not be stored since the disk was full \\(10 min\\)"),
            String::from("nats was restarted: events are stored again"),
        ]
    );
    Ok(())
}


#[test]
fn a_disk_that_fills_during_the_send_stops_the_command() -> TestResult {
    let host = armed_with_a_message()?;
    put(&host, "answer", "fill")?;
    let now = BOOT + UNHEALTHY_AFTER;
    let (code, log) = logged(Level::INFO, || tick(&host, now))?;
    assert_eq!((code, sent(&host)?.len()), (COMPLETE, 1));
    assert!(log.contains(FULL_AGAIN) && !log.contains("nats is restarted\n"), "{log}");
    assert!(acts(&host)?.is_empty());
    assert_eq!((bus(&host)?.armed, bus(&host)?.last_restart), (true, Some(now)));
    Ok(())
}


#[test]
fn an_end_that_cannot_be_stored_fails_the_run_and_costs_one_restart_600_seconds_later() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "restart", "0 running block\n")?;
    let (code, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert_eq!(code, FAILED);
    assert!(log.contains("the run failed: the state file cannot be written ("), "{log}");
    fs::remove_dir(at(&host, "run/state.json.new"))?;
    put(&host, "restart", "0 running\n")?;
    minutes(&host, DUE + TICK, DUE + BETWEEN_RESTARTS - TICK)?;
    assert_eq!(acts(&host)?.len(), 1);
    minutes(&host, DUE + BETWEEN_RESTARTS, DUE + HOUR)?;
    assert_eq!(acts(&host)?.len(), 1 + 1);
    Ok(())
}


#[test]
fn an_unread_disk_is_neither_full_nor_with_room() -> TestResult {
    let never = watched(&[nats(NATS, "running")])?;
    put(&never, "volume", "unread")?;
    minutes(&never, BOOT, BOOT + BETWEEN_RESTARTS)?;
    assert!(!bus(&never)?.armed && acts(&never)?.is_empty());
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "volume", "unread")?;
    let (_, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert!(log.contains(NO_ROOM) && acts(&host)?.is_empty(), "{log}");
    free(&host, ROOM)?;
    minutes(&host, DUE + TICK, DUE + ROOM_LASTS)?;
    assert!(acts(&host)?.is_empty());
    tick(&host, DUE + TICK + ROOM_LASTS)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    Ok(())
}


#[test]
fn without_the_setting_nothing_is_done_and_nothing_is_told() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    assert!(state(&host)?.records.contains_key("(events)"));
    put(&host, "settings.yaml", bus_settings(&host, ""))?;
    let (_, log) = logged(Level::INFO, || tick(&host, DUE))?;
    assert!(
        log.lines().count() == 1 && log.contains("changed: restart_nats_after_full_disk\n"),
        "{log}"
    );
    free(&host, FULL - 1)?;
    minutes(&host, DUE + TICK, DUE + HOUR)?;
    assert!(acts(&host)?.is_empty() && sent(&host)?.is_empty());
    assert_eq!(state(&host)?.bus, None);
    let text = text_of(&host, "run/state.json")?;
    assert!(["(events)", "\"bus\"", "restart_nats"].iter().all(|name| !text.contains(name)), "{text}");
    Ok(())
}


#[test]
fn the_setting_names_a_watched_disk() -> TestResult {
    let host = watched(&[])?;
    assert!(is_accepted(&host, bus_settings(&host, SETTING).as_bytes())?);
    let text = text_of(&host, "run/state.json")?;
    let place = "\"ca_file\":null,\"restart_nats_after_full_disk\":\"data\",\"disks\":[";
    assert!(text.contains(place) && text.contains("\"accepted\":{\"expected\":["), "{text}");
    let refused = [
        bus_settings(&host, "restart_nats_after_full_disk: other\n"),
        bus_settings(&host, "restart_nats_after_full_disk: \"\"\n"),
        format!("{SETTINGS}{SETTING}"),
        format!("{SETTINGS}{SETTING}files: [{{name: data, path: /a, max_age_seconds: 3600}}]\n"),
    ];
    refused.iter().try_for_each(|settings| -> TestResult {
        let (_, log) = logged(Level::INFO, || is_accepted(&host, settings.as_bytes()).map(u8::from))?;
        assert!(log.contains("the setting `restart_nats_after_full_disk` is not valid"), "{log}");
        assert_eq!(state(&host)?.accepted, None);
        Ok(())
    })
}


#[test]
fn the_last_accepted_setting_acts_while_the_file_is_refused() -> TestResult {
    let host = armed(&[nats(NATS, "running")])?;
    put(&host, "settings.yaml", "disks: [\n")?;
    tick(&host, DUE)?;
    assert_eq!(acts(&host)?, [restart_of(NATS)]);
    Ok(())
}


#[test]
fn the_events_are_told_after_ten_minutes_with_or_without_docker() -> TestResult {
    let told = |mode: &str| -> TestResult {
        let host = watched(&[nats(NATS, "running")])?;
        put(&host, "mode", mode)?;
        free(&host, FULL - 1)?;
        minutes(&host, BOOT, BOOT + UNHEALTHY_AFTER - TICK)?;
        tick(&host, BOOT + UNHEALTHY_AFTER - 1)?;
        assert!(sent(&host)?.is_empty());
        minutes(&host, BOOT + UNHEALTHY_AFTER, BOOT + HOUR)?;
        let events = "Events may not be stored since the disk was full \\(10 min\\)";
        assert_eq!(bodies(&host)?.iter().filter(|body| body.contains(events)).count(), 1);
        assert_eq!(sent(&host)?.len(), 1);
        Ok(())
    };
    told("ok")?;
    told("down")
}


#[test]
fn a_nats_left_stopped_has_its_own_text() -> TestResult {
    let host = stopped_by_a_restart()?;
    free(&host, 0)?;
    tick(&host, BOOT + UNHEALTHY_AFTER)?;
    let text = "Events are not stored: nats is stopped and its restart did not work\\. \
                Ostyr tries to start it every minute once the disk has 3 GiB free \\(10 min\\)";
    assert_eq!(last_body(&host)?, text);
    Ok(())
}


#[test]
fn a_restart_gets_its_own_limit() -> TestResult {
    let mut host = armed(&[nats(NATS, "running")])?;
    let shared = EXECUTABLES.as_ref().map_err(Clone::clone)?;
    symlink(shared.path().join("timeout"), at(&host, "timeout"))?;
    host.tools.timeout = at(&host, "timeout");
    let readings = "--kill-after=1\n60\n--kill-after=1\n60\n";
    put(&host, "restart", "1 exited\n")?;
    tick(&host, DUE)?;
    tick(&host, DUE + TICK)?;
    let one_run = format!("{readings}--kill-after=1\n61\n");
    assert_eq!(text_of(&host, "limits")?, format!("{one_run}{one_run}"));
    assert_eq!(acts(&host)?, [restart_of(NATS), start_of(NATS)]);
    let mut frozen = armed(&[nats(NATS, "running")])?;
    frozen.tools.restart_limit_seconds = SHORT_LIMIT;
    put(&frozen, "restart", "hang\n")?;
    let (code, log) = logged(Level::INFO, || tick(&frozen, DUE))?;
    assert_eq!(code, COMPLETE);
    assert!(
        log.contains("nats could not be restarted: a Docker command ended with exit code 124\n"),
        "{log}"
    );
    assert!(bus(&frozen)?.armed);
    Ok(())
}


#[test]
fn nothing_of_the_text_of_docker_is_kept() -> TestResult {
    let host = armed_with_a_message()?;
    put(&host, "restart", "1 exited\n")?;
    let now = BOOT + UNHEALTHY_AFTER;
    let (_, failed) = logged(Level::TRACE, || tick(&host, now))?;
    let (_, cured) = logged(Level::TRACE, || tick(&host, now + TICK))?;
    assert_eq!(acts(&host)?, [restart_of(NATS), start_of(NATS)]);
    let kept = [failed, cured, text_of(&host, "run/state.json")?, text_of(&host, "sent")?];
    assert!(kept.iter().all(|text| !text.contains(DOCKER_TEXT) && !text.contains(MARKER)), "{kept:?}");
    Ok(())
}


#[test]
fn a_forged_id_in_the_state_is_never_an_argument() -> TestResult {
    ["--help", "all", &id(OTHER)].iter().try_for_each(|forged| -> TestResult {
        let host = armed(&[nats(NATS, "exited")])?;
        let mut kept = state(&host)?;
        kept.bus = kept.bus.map(|clock| BusState {
            tried: Some((*forged).to_string()),
            ..clock
        });
        store_state(&at(&host, "run/state.json"), &kept)?;
        minutes(&host, DUE, DUE + BETWEEN_RESTARTS)?;
        assert!(acts(&host)?.is_empty());
        containers(&host, &[nats(NATS, "running")])?;
        tick(&host, DUE + HOUR)?;
        assert_eq!(acts(&host)?, [restart_of(NATS)]);
        Ok(())
    })
}


#[test]
fn a_state_of_the_version_before_is_read_and_its_messages_are_not_sent_again() -> TestResult {
    let host = watched(&[nats(NATS, "running")])?;
    let volume = path_of(&host, "volume");
    let older = format!(
        r#"{{"records":{{"(data)":{{"container":null,"restarts":0,"not_serving_since":1000,"unhealthy_since":1000,"serving_since":null,"reported_at":1600,"settled":false}}}},"accepted":{{"expected":[],"ignored":[],"unhealthy_after_seconds":600,"not_serving_after_seconds":2100,"settled_after_seconds":1800,"repeat_after_seconds":86400,"ca_file":null,"disks":[{{"name":"data","path":"{volume}","min_free_bytes":1073741824}}],"files":[]}},"started_sent":true,"send_tries":0,"last_try":0}}"#
    );
    put(&host, "run/state.json", older)?;
    free(&host, 0)?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(
        log.contains("changed: restart_nats_after_full_disk\n") && !log.contains("refused"),
        "{log}"
    );
    assert!(sent(&host)?.is_empty() && bus(&host)?.armed);
    Ok(())
}
