use crate::cgroup::{exec, mkdir, report, tree_parts};
use crate::docker_names::{config, container_in, id_of, LABEL_EDGE, SECRET};
use crate::run::{function_body_tokens, APP_SOURCE};
use crate::support::captured_logs_at;
use crate::types::TestResult;
use agent_linux::cgroup::{path_verdict, CgroupInput, Verdict, CGROUP_CACHE_ENTRIES};
use agent_linux::container::{parse_cgroup, Container, Lookup};
use agent_linux::container_names::{
    name_containers, remember_name, ContainerNames, NameEntry, CONTAINER_NAME_REFRESH_SECONDS, CONTAINER_NAME_RETRY_SECONDS,
    MAX_CONTAINER_NAME_READS, NAME_BAD_JSON, NAME_DIR_REFUSED, NAME_DIR_UNREADABLE, NAME_MISMATCH, NAME_OVER_BUDGET, NAME_REFUSED, NAME_TOO_BIG,
    NAME_UNNAMED, NAME_UNREADABLE, NAME_UNVERIFIED,
};
use agent_linux::docker_names::CONFIG_FILE;
use agent_linux::exec_events::{deliver_or_stop_with, Delivery, ExecHealth, ExecSink, Losses, DATASET_EXEC, DATASET_STATUS};
use agent_linux::file_events::OwnProcess;
use agent_linux::model::{DockerLogsSettings, SourceSettings};
use agent_linux::types::{MonotonicFn, SpoolLock};
use arc_swap::ArcSwap;
use ebpf_probes::drain::Drained;
use ebpf_probes::record::{CgroupRecord, FilenameStatus};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use tempfile::TempDir;


const ENVELOPE_LIMIT: usize = 1_048_576;


const ROOMY_SPOOL: u64 = 100_000_000;


const OWN_PID: u32 = 1_000_000;


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const EXEC_NANOS: u64 = 11_000_000_000;


const SCOPE_LEVEL: u32 = 2;


const ID_WIDTH: usize = 64;


const CONFIG_CAP: u64 = 1_048_576;


const SHOWN: usize = 12;


const EXPECTED_READS: usize = 32;


const OVER_READS: usize = EXPECTED_READS + 1;


const LONG_NAME: usize = 65;


const STORM: usize = 50;


const PAIR: u64 = 2;


const REFRESH: u64 = 300;


const RETRY: u64 = 10;


const ENTRY_BOUND: u64 = 4096;


const RUN_LINUX_WITH: &str = "run_linux_with";


const SINK_LITERAL: &str = "ExecSink {";


const LIVE_BINDING: &str = "let docker_settings = add_docker_subscriber (& mut engine)";


const ANY_BINDING: &str = "docker_settings =";


const LIVE_FIELD: &str = "docker : Arc :: clone (& docker_settings)";


struct Rig {
    _tree: TempDir,
    sink: ExecSink,
    containers: PathBuf,
}


struct Polled {
    state: Delivery,
    execs: Vec<Value>,
    faults: BTreeMap<&'static str, u64>,
}


fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


fn at_start() -> u64 {
    0
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let tree = tree_parts()?;
    let work = tree.dir.path().join("work");
    let containers = work.join("containers");
    fs::create_dir_all(&containers)?;
    let sink = ExecSink {
        spool: work.join("spool"),
        sending: work.join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: ROOMY_SPOOL,
            ..SourceSettings::default()
        })),
        offset: fixed_offset,
        monotonic: at_start,
        line_limit: ENVELOPE_LIMIT,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
        host: None,
        read_cgroup: crate::support::no_cgroup,
        cgroup: tree.env.clone(),
        paths: crate::support::no_paths(),
        docker: docker_at(&containers),
        namespaces: Default::default(),
        created_unseen: false,
    };
    Ok(Rig {
        _tree: tree.dir,
        sink,
        containers,
    })
}


fn docker_at(containers: &Path) -> agent_linux::types::SharedDocker {
    Arc::new(ArcSwap::from_pointee(DockerLogsSettings {
        enabled: false,
        containers_dir: containers.to_path_buf(),
        ..DockerLogsSettings::default()
    }))
}


fn quiet() -> Delivery {
    Delivery {
        written: Some(ExecHealth::default()),
        last_status: Some(u64::MAX),
        ..Delivery::default()
    }
}


fn numbered(number: usize) -> String {
    format!("{number:0ID_WIDTH$x}")
}


fn shown(id: &str) -> String {
    id.chars().take(SHOWN).collect()
}


fn docker_scope(id: &str) -> String {
    format!("/system.slice/docker-{id}.scope")
}


fn named(rig: &Rig, id: &str, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    Ok(container_in(
        &rig.containers,
        id,
        &config(id, &json!(format!("/{name}")).to_string(), "{}"),
    )?)
}


/// One poll through the function the probe thread calls: a mkdir record and an exec record per path, on an emptied spool.
fn poll_paths(rig: &Rig, state: Delivery, clock: MonotonicFn, paths: &[String]) -> Result<Polled, Box<dyn Error>> {
    let ids: Vec<u64> = (0..paths.len() as u64).map(|index| u64::MAX - index).collect();
    let directories: Vec<CgroupRecord> = ids
        .iter()
        .zip(paths)
        .map(|(id, path)| mkdir(*id, SCOPE_LEVEL, path, FilenameStatus::Complete))
        .collect();
    let execs = ids.iter().map(|id| exec(*id, EXEC_NANOS)).collect::<Result<_, _>>()?;
    poll_records(rig, state, clock, (execs, directories))
}


fn poll_records(
    rig: &Rig,
    state: Delivery,
    clock: MonotonicFn,
    records: (Vec<ebpf_probes::record::ExecRecord>, Vec<CgroupRecord>),
) -> Result<Polled, Box<dyn Error>> {
    let (execs, directories) = records;
    let expected = execs.len();
    let sink = ExecSink {
        monotonic: clock,
        ..rig.sink.clone()
    };
    fs::write(&sink.spool, "")?;
    let counted = report(0, 0, false);
    let input = CgroupInput {
        report: Some(&counted),
        records: &directories,
        attached: true,
    };
    let drained = Drained {
        records: execs,
        report: report(0, 0, false),
    };
    let before = state.losses.container_name.clone();
    let stop = AtomicBool::new(false);
    let (failures, _receiver) = channel();
    let polled = deliver_or_stop_with(&sink, state, (&drained, &input), &stop, &failures);
    assert!(!stop.load(Ordering::Relaxed));
    let events = spooled(&sink.spool, DATASET_EXEC)?;
    assert_eq!(events.len(), expected);
    let faults = polled
        .losses
        .container_name
        .iter()
        .map(|(word, count)| (*word, count - before.get(word).copied().unwrap_or(0)))
        .filter(|(_, count)| *count > 0)
        .collect();
    Ok(Polled {
        state: polled,
        execs: events,
        faults,
    })
}


fn spooled(path: &Path, dataset: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let events: Vec<Value> = fs::read_to_string(path)?
        .lines()
        .map(|line| {
            siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).map_err(|error| format!("{error:?}"))?;
            serde_json::from_str(line).map_err(|error| error.to_string())
        })
        .collect::<Result<_, String>>()?;
    Ok(events
        .into_iter()
        .filter(|event| event.pointer("/event/dataset").and_then(Value::as_str) == Some(dataset))
        .collect())
}


fn name_of(event: &Value) -> Option<&str> {
    event.pointer("/container/name").and_then(Value::as_str)
}


fn names_of(polled: &Polled) -> Vec<Option<&str>> {
    polled.execs.iter().map(name_of).collect()
}


fn poll_one(rig: &Rig, state: Delivery, clock: MonotonicFn, id: &str) -> Result<Polled, Box<dyn Error>> {
    poll_paths(rig, state, clock, &[docker_scope(id)])
}


fn docker_lookup(id: &str) -> Lookup {
    Lookup::Found(Container {
        id: shown(id),
        runtime: "docker",
        full_id: Some(id.to_owned()),
        name: None,
    })
}


#[test]
fn an_exec_in_a_docker_container_carries_the_name_docker_gave_it() -> TestResult {
    let rig = rig()?;
    let (scoped, bare) = (id_of('a'), id_of('b'));
    named(&rig, &scoped, "ostyr-postgres-1")?;
    named(&rig, &bare, "web")?;
    assert!(!rig.sink.docker.load().enabled);
    let polled = poll_paths(&rig, quiet(), at_start, &[docker_scope(&scoped), format!("/docker/{bare}")])?;
    let containers: Vec<Option<&Value>> = polled.execs.iter().map(|event| event.get("container")).collect();
    assert_eq!(
        containers,
        [
            Some(&json!({"id": shown(&scoped), "runtime": "docker", "name": "ostyr-postgres-1"})),
            Some(&json!({"id": shown(&bare), "runtime": "docker", "name": "web"})),
        ]
    );
    assert_eq!(polled.faults, BTreeMap::new());
    assert!(!fs::read_to_string(&rig.sink.spool)?.contains(&scoped));
    Ok(())
}


fn forged_user_scope(_pid: rustix::process::Pid, _name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    let id = id_of('a');
    Ok(format!("0::/user.slice/user-1000.slice/user@1000.service/app.slice/docker-{id}.scope\n").into_bytes())
}


#[test]
fn an_id_read_from_proc_never_gets_a_name() -> TestResult {
    let mut rig = rig()?;
    rig.sink.read_cgroup = forged_user_scope;
    let id = id_of('a');
    named(&rig, &id, "ostyr-postgres-1")?;
    let forged = poll_records(&rig, quiet(), at_start, (vec![exec(0, EXEC_NANOS)?], Vec::new()))?;
    let expected = json!({"id": shown(&id), "runtime": "docker"});
    assert_eq!(forged.execs.first().and_then(|event| event.get("container")), Some(&expected));
    assert_eq!(forged.faults, BTreeMap::from([(NAME_UNVERIFIED, 1)]));
    let genuine = mkdir(u64::MAX, SCOPE_LEVEL, &docker_scope(&id), FilenameStatus::Complete);
    let mixed = vec![exec(u64::MAX, EXEC_NANOS)?, exec(0, EXEC_NANOS)?, exec(0, EXEC_NANOS)?];
    let beside = poll_records(&rig, forged.state, at_start, (mixed, vec![genuine]))?;
    assert_eq!(names_of(&beside), [Some("ostyr-postgres-1"), None, None]);
    assert_eq!(beside.faults, BTreeMap::from([(NAME_UNVERIFIED, PAIR)]));
    Ok(())
}


#[test]
fn the_full_id_is_kept_by_the_anchored_grammar_and_cleared_by_the_proc_one() -> TestResult {
    let id = id_of('a');
    for path in [docker_scope(&id), format!("/docker/{id}")] {
        let anchored = match path_verdict(SCOPE_LEVEL, &path, false) {
            Verdict::Container(found) => found,
            other => Err(format!("{other:?}"))?,
        };
        assert_eq!(
            (anchored.full_id.as_deref(), anchored.id.as_str()),
            (Some(id.as_str()), shown(&id).as_str())
        );
        let proc = parse_cgroup(format!("0::{path}\n").as_bytes()).ok_or("no container")?;
        assert_eq!((proc.full_id, proc.id, proc.name), (None, shown(&id), None));
    }
    Ok(())
}


fn fault_of(rig: &Rig, id: &str) -> Result<BTreeMap<&'static str, u64>, Box<dyn Error>> {
    let polled = poll_one(rig, quiet(), at_start, id)?;
    let expected = json!({"id": shown(id), "runtime": "docker"});
    assert_eq!(polled.execs.first().and_then(|event| event.get("container")), Some(&expected));
    Ok(polled.faults)
}


fn text_fault(rig: &Rig, text: &str) -> Result<BTreeMap<&'static str, u64>, Box<dyn Error>> {
    let id = id_of('a');
    container_in(&rig.containers, &id, text)?;
    fault_of(rig, &id)
}


fn labels(count: usize) -> String {
    let entries: Vec<String> = (0..count).map(|number| format!(r#""k{number}":"v""#)).collect();
    format!("{{{}}}", entries.join(","))
}


#[test]
fn each_fault_is_one_word_and_the_event_is_still_written() -> TestResult {
    let _log = crate::support::scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let word = |found: &'static str| BTreeMap::from([(found, 1)]);
    let long = format!("\"/{}\"", "a".repeat(LONG_NAME));
    let nameless = format!(r#"{{"ID":"{id}"}}"#);
    let bad_service = r#"{"com.docker.compose.service":"a\u001bb"}"#;
    let texts = [
        ("escape", config(&id, r#""/\u001b[31mx""#, "{}"), NAME_REFUSED),
        ("bidi", config(&id, r#""/\u202eevil""#, "{}"), NAME_REFUSED),
        ("long", config(&id, &long, "{}"), NAME_REFUSED),
        ("refused beside a label flood", config(&id, &long, &labels(LABEL_EDGE)), NAME_REFUSED),
        ("other id", config(&id_of('b'), r#""/web""#, "{}"), NAME_MISMATCH),
        ("torn", "{".to_owned(), NAME_BAD_JSON),
        ("no name", nameless.clone(), NAME_UNNAMED),
        ("no name beside a label flood", config(&id, "null", &labels(LABEL_EDGE)), NAME_UNNAMED),
        ("no name beside a bad service", config(&id, "null", bad_service), NAME_REFUSED),
        (
            "no name beside a bad config",
            format!(r#"{{"ID":"{id}","Config":"text"}}"#),
            NAME_BAD_JSON,
        ),
    ];
    for (label, text, expected) in texts {
        assert_eq!(text_fault(&rig, &text)?, word(expected), "{label}");
    }
    let path = rig.containers.join(&id).join(CONFIG_FILE);
    File::create(&path)?.set_len(CONFIG_CAP + 1)?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_TOO_BIG));
    fs::remove_file(&path)?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_UNREADABLE));
    let elsewhere = rig.containers.with_file_name("elsewhere.json");
    fs::write(&elsewhere, config(&id, r#""/stolen""#, "{}"))?;
    symlink(&elsewhere, &path)?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_UNREADABLE));
    fs::remove_file(&path)?;
    fs::hard_link(&elsewhere, &path)?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_UNREADABLE));
    fs::remove_file(&path)?;
    rustix::fs::mknodat(rustix::fs::CWD, &path, rustix::fs::FileType::Fifo, rustix::fs::Mode::RUSR, 0)?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_UNREADABLE));
    Ok(())
}


#[test]
fn a_missing_or_symlinked_directory_is_named_by_its_level() -> TestResult {
    let _log = crate::support::scoped_logging();
    let rig = rig()?;
    let (id, other) = (id_of('a'), id_of('b'));
    named(&rig, &other, "other")?;
    let word = |found: &'static str| BTreeMap::from([(found, 1)]);
    assert_eq!(fault_of(&rig, &id)?, word(NAME_DIR_REFUSED));
    symlink(rig.containers.join(&other), rig.containers.join(&id))?;
    assert_eq!(fault_of(&rig, &id)?, word(NAME_DIR_REFUSED));
    let linked = rig.containers.with_file_name("linked");
    symlink(&rig.containers, &linked)?;
    for path in [linked, rig.containers.with_file_name("absent")] {
        rig.sink.docker.store(docker_at(&path).load_full());
        let polled = poll_paths(&rig, quiet(), at_start, &[docker_scope(&other), docker_scope(&id)])?;
        assert_eq!(names_of(&polled), [None, None]);
        assert_eq!(polled.faults, word(NAME_DIR_UNREADABLE));
        assert_eq!(
            polled.state.names.entries.values().filter(|entry| entry.name.is_none()).count() as u64,
            PAIR
        );
    }
    Ok(())
}


#[test]
fn a_leading_dash_is_kept_as_data() -> TestResult {
    let rig = rig()?;
    let id = id_of('a');
    named(&rig, &id, "-rm")?;
    let polled = poll_one(&rig, quiet(), at_start, &id)?;
    assert_eq!((names_of(&polled), polled.faults.len()), (vec![Some("-rm")], 0));
    Ok(())
}


#[test]
fn a_refused_service_label_beside_a_good_name_counts_nothing() -> TestResult {
    let rig = rig()?;
    let id = id_of('a');
    for hostile in [r#"{"com.docker.compose.service":"a\u001bb"}"#.to_owned(), labels(LABEL_EDGE)] {
        container_in(&rig.containers, &id, &config(&id, r#""/web""#, &hostile))?;
        let polled = poll_one(&rig, quiet(), at_start, &id)?;
        assert_eq!((names_of(&polled), polled.faults.len()), (vec![Some("web")], 0));
    }
    Ok(())
}


#[test]
fn a_name_is_read_once_per_refresh_and_blanked_by_a_failed_one() -> TestResult {
    let _log = crate::support::scoped_logging();
    assert_eq!((CONTAINER_NAME_REFRESH_SECONDS, CONTAINER_NAME_RETRY_SECONDS), (REFRESH, RETRY));
    let rig = rig()?;
    let id = id_of('a');
    let path = named(&rig, &id, "web")?;
    let storm: Vec<String> = vec![docker_scope(&id); STORM];
    let first = poll_paths(&rig, quiet(), at_start, &storm)?;
    assert_eq!(names_of(&first), vec![Some("web"); STORM]);
    named(&rig, &id, "web2")?;
    let young = poll_one(&rig, first.state, || REFRESH - 1, &id)?;
    assert_eq!(names_of(&young), [Some("web")]);
    let renewed = poll_one(&rig, young.state, || REFRESH, &id)?;
    assert_eq!((names_of(&renewed), renewed.faults.len()), (vec![Some("web2")], 0));
    fs::remove_file(&path)?;
    let blanked = poll_paths(&rig, renewed.state, || REFRESH + REFRESH, &storm)?;
    assert_eq!(names_of(&blanked), vec![None; STORM]);
    assert_eq!(blanked.faults, BTreeMap::from([(NAME_UNREADABLE, 1)]));
    named(&rig, &id, "web3")?;
    let waiting = poll_one(&rig, blanked.state, || REFRESH + REFRESH + RETRY - 1, &id)?;
    assert_eq!((names_of(&waiting), waiting.faults.len()), (vec![None], 0));
    let back = poll_one(&rig, waiting.state, || REFRESH + REFRESH + RETRY, &id)?;
    assert_eq!((names_of(&back), back.faults.len()), (vec![Some("web3")], 0));
    Ok(())
}


#[test]
fn reads_per_drain_are_capped_and_the_rest_come_with_the_next_drain() -> TestResult {
    assert_eq!(MAX_CONTAINER_NAME_READS, EXPECTED_READS);
    let rig = rig()?;
    let ids: Vec<String> = (0..OVER_READS).map(numbered).collect();
    ids.iter()
        .enumerate()
        .try_for_each(|(number, id)| named(&rig, id, &format!("web{number}")).map(|_| ()))?;
    let paths: Vec<String> = ids.iter().map(|id| docker_scope(id)).collect();
    let expected: Vec<String> = (0..OVER_READS).map(|number| format!("web{number}")).collect();
    let all: Vec<Option<&str>> = expected.iter().map(|name| Some(name.as_str())).collect();
    let capped: Vec<Option<&str>> = all.iter().take(EXPECTED_READS).copied().chain([None]).collect();
    let first = poll_paths(&rig, quiet(), at_start, &paths)?;
    assert_eq!(names_of(&first), capped);
    assert_eq!(first.faults, BTreeMap::from([(NAME_OVER_BUDGET, 1)]));
    assert_eq!(first.state.names.entries.len(), EXPECTED_READS);
    let second = poll_paths(&rig, first.state, at_start, &paths)?;
    assert_eq!((names_of(&second), second.faults.len()), (all, 0));
    let expired = poll_paths(&rig, second.state, || REFRESH, &paths)?;
    assert_eq!(names_of(&expired), capped);
    assert_eq!(expired.faults, BTreeMap::from([(NAME_OVER_BUDGET, 1)]));
    Ok(())
}


#[test]
fn a_refused_directory_spends_the_read_budget() -> TestResult {
    let rig = rig()?;
    let ids: Vec<String> = (0..OVER_READS).map(numbered).collect();
    named(&rig, ids.last().ok_or("no id")?, "last")?;
    let paths: Vec<String> = ids.iter().map(|id| docker_scope(id)).collect();
    let first = poll_paths(&rig, quiet(), at_start, &paths)?;
    assert_eq!(names_of(&first), vec![None; OVER_READS]);
    assert_eq!(
        first.faults,
        BTreeMap::from([(NAME_DIR_REFUSED, EXPECTED_READS as u64), (NAME_OVER_BUDGET, 1)])
    );
    let second = poll_paths(&rig, first.state, at_start, &paths)?;
    assert_eq!((names_of(&second).last(), second.faults.len()), (Some(&Some("last")), 0));
    Ok(())
}


#[test]
fn the_cache_drops_its_oldest_entry_at_the_bound() -> TestResult {
    assert_eq!(CGROUP_CACHE_ENTRIES as u64, ENTRY_BOUND);
    let entry = |read_at: u64| NameEntry {
        name: Some("web".to_owned()),
        read_at,
    };
    let full: BTreeMap<String, NameEntry> = (0..CGROUP_CACHE_ENTRIES)
        .map(|number| (numbered(number), entry(ENTRY_BOUND - number as u64)))
        .collect();
    let oldest = numbered(CGROUP_CACHE_ENTRIES - 1);
    let renewed = remember_name(full.clone(), numbered(0), entry(ENTRY_BOUND));
    assert!(renewed.contains_key(&oldest) && renewed.len() == CGROUP_CACHE_ENTRIES);
    let rig = rig()?;
    let id = id_of('f');
    named(&rig, &id, "new")?;
    let state = Delivery {
        names: ContainerNames {
            containers_dir: rig.containers.clone(),
            entries: full,
        },
        ..quiet()
    };
    let polled = poll_one(&rig, state, || REFRESH, &id)?;
    let entries = &polled.state.names.entries;
    assert_eq!(names_of(&polled), [Some("new")]);
    assert_eq!(entries.len(), CGROUP_CACHE_ENTRIES);
    assert!(entries.contains_key(&id) && entries.contains_key(&numbered(0)) && !entries.contains_key(&oldest));
    Ok(())
}


#[test]
fn a_changed_containers_directory_empties_the_cache() -> TestResult {
    let rig = rig()?;
    let (id, gone) = (id_of('a'), id_of('b'));
    named(&rig, &id, "web")?;
    named(&rig, &gone, "old")?;
    let first = poll_paths(&rig, quiet(), at_start, &[docker_scope(&id), docker_scope(&gone)])?;
    let moved = rig.containers.with_file_name("moved");
    container_in(&moved, &id, &config(&id, r#""/moved""#, "{}"))?;
    rig.sink.docker.store(docker_at(&moved).load_full());
    let second = poll_one(&rig, first.state, at_start, &id)?;
    assert_eq!(names_of(&second), [Some("moved")]);
    assert_eq!(second.state.names.entries.keys().collect::<Vec<_>>(), [&id]);
    assert_eq!(second.state.names.containers_dir, moved);
    Ok(())
}


#[test]
fn a_drain_without_a_docker_container_never_opens_the_containers_directory() -> TestResult {
    let rig = rig()?;
    fs::remove_dir(&rig.containers)?;
    let host = poll_paths(&rig, quiet(), at_start, &["/user.slice/session.scope".to_owned()])?;
    assert_eq!(
        (host.execs.first().and_then(|event| event.get("container")), host.faults.len()),
        (None, 0)
    );
    let empty = poll_paths(&rig, host.state, at_start, &[])?;
    assert_eq!(empty.faults, BTreeMap::new());
    Ok(())
}


#[test]
fn a_runtime_other_than_docker_is_never_looked_up() -> TestResult {
    let rig = rig()?;
    let id = id_of('a');
    named(&rig, &id, "web")?;
    let podman = format!("/machine.slice/libpod-{id}.scope");
    let alone = poll_paths(&rig, quiet(), at_start, std::slice::from_ref(&podman))?;
    let expected = json!({"id": shown(&id), "runtime": "podman"});
    assert_eq!(alone.execs.first().and_then(|event| event.get("container")), Some(&expected));
    assert_eq!((alone.faults.len(), alone.state.names.entries.len()), (0, 0));
    let beside = poll_paths(&rig, quiet(), at_start, &[docker_scope(&id), podman])?;
    assert_eq!(names_of(&beside), [Some("web"), None]);
    Ok(())
}


#[test]
fn the_env_of_a_container_reaches_no_event_status_or_log() -> TestResult {
    let rig = rig()?;
    let (good, torn) = (id_of('a'), id_of('b'));
    named(&rig, &good, "web")?;
    container_in(
        &rig.containers,
        &torn,
        &format!(r#"{{"ID":"{torn}","Config":{{"Env":["{SECRET}"],"Labels":}}}}"#),
    )?;
    let mut done = None;
    let logs = captured_logs_at(tracing::Level::TRACE, || {
        done = Some(poll_paths(&rig, Delivery::default(), at_start, &[docker_scope(&good), docker_scope(&torn)]).map_err(|error| error.to_string()));
    })?;
    let polled = done.ok_or("no poll")??;
    assert_eq!(names_of(&polled), [Some("web"), None]);
    let status = spooled(&rig.sink.spool, DATASET_STATUS)?;
    assert_eq!(
        status.first().and_then(|event| event.pointer("/ostyr/exec_probe/container_name")),
        Some(&json!({NAME_BAD_JSON: 1}))
    );
    let everything = format!("{logs}{}{:?}", fs::read_to_string(&rig.sink.spool)?, polled.state);
    assert!(!everything.contains(SECRET));
    assert!(!logs.contains(&torn) && !status.iter().any(|event| event.to_string().contains(&shown(&torn))));
    Ok(())
}


#[test]
fn the_name_counts_reach_the_status_line_and_make_it_due() -> TestResult {
    let rig = rig()?;
    let ids = [id_of('a'), id_of('b')];
    let paths: Vec<String> = ids.iter().map(|id| docker_scope(id)).collect();
    let polled = poll_paths(&rig, Delivery::default(), at_start, &paths)?;
    assert_eq!((polled.state.losses.clone(), polled.state.last_status), (Losses::default(), Some(0)));
    let status = spooled(&rig.sink.spool, DATASET_STATUS)?;
    assert_eq!(status.len(), 1);
    assert_eq!(
        status.first().and_then(|event| event.pointer("/ostyr/exec_probe/container_name")),
        Some(&json!({NAME_DIR_REFUSED: PAIR}))
    );
    let held = poll_paths(&rig, polled.state, || RETRY, &paths)?;
    let added = poll_paths(&rig, held.state, || RETRY + RETRY, &paths)?;
    assert_eq!(added.state.losses.container_name, BTreeMap::from([(NAME_DIR_REFUSED, PAIR + PAIR)]));
    Ok(())
}


#[test]
fn a_lookup_without_a_container_is_unchanged_beside_a_named_one() -> TestResult {
    let rig = rig()?;
    let id = id_of('a');
    named(&rig, &id, "web")?;
    let lookups = vec![docker_lookup(&id), Lookup::Absent, Lookup::Gone, Lookup::Unreadable];
    let (cache, labelled, faults) = name_containers(ContainerNames::default(), &rig.containers, lookups, 1);
    assert_eq!(labelled.get(1..), Some([Lookup::Absent, Lookup::Gone, Lookup::Unreadable].as_slice()));
    assert_eq!(
        cache,
        ContainerNames {
            containers_dir: rig.containers.clone(),
            entries: BTreeMap::from([(
                id,
                NameEntry {
                    name: Some("web".to_owned()),
                    read_at: 1
                }
            )]),
        }
    );
    assert_eq!(faults, BTreeMap::new());
    Ok(())
}


/// The text of the one sink literal of a body, up to its closing brace; none when there are several or none.
fn sink_literal(body: &str) -> Option<String> {
    let literals: Vec<&str> = body.split(SINK_LITERAL).skip(1).collect();
    literals.first().filter(|_| literals.len() == 1).map(|rest| {
        rest.chars()
            .scan(1, |depth: &mut i64, letter| {
                *depth += match letter {
                    '{' => 1,
                    '}' => -1,
                    _ => 0,
                };
                (*depth > 0).then_some(letter)
            })
            .collect()
    })
}


fn sink_takes_the_live_docker_settings(source: &str) -> Result<bool, Box<dyn Error>> {
    let body = function_body_tokens(source, RUN_LINUX_WITH)?.ok_or("run_linux_with not found")?;
    Ok(body.matches(LIVE_BINDING).count() == 1
        && body.matches(ANY_BINDING).count() == 1
        && sink_literal(&body).is_some_and(|literal| literal.contains(LIVE_FIELD)))
}


#[test]
fn the_exec_sink_takes_the_live_docker_settings() -> TestResult {
    assert!(sink_takes_the_live_docker_settings(APP_SOURCE)?);
    Ok(())
}


#[test]
fn the_docker_wiring_pin_refuses_a_default_a_fresh_and_a_misplaced_setting() -> TestResult {
    let body = |binding: &str, sink: &str| format!("pub async fn run_linux_with() {{ {binding} let env = ProbeEnv {{ {sink} }}; }}");
    let live = "let docker_settings = add_docker_subscriber(&mut engine);";
    let good = body(live, "sink: ExecSink { cgroup: Env { root: 1 }, docker: Arc::clone(&docker_settings) }");
    assert!(sink_takes_the_live_docker_settings(&good)?);
    let refused = [
        body(live, "sink: ExecSink { docker: SharedDocker::default() }"),
        body(
            live,
            "sink: ExecSink { docker: Arc::new(ArcSwap::from_pointee(docker_settings.load().as_ref().clone())) }",
        ),
        body(live, "sink: ExecSink { lock: 1 }, docker: Arc::clone(&docker_settings)"),
        body(
            "let docker_settings = SharedDocker::default();",
            "sink: ExecSink { docker: Arc::clone(&docker_settings) }",
        ),
        body(
            &format!("{live} let docker_settings = SharedDocker::default();"),
            "sink: ExecSink { docker: Arc::clone(&docker_settings) }",
        ),
        body(live, "docker: 1"),
    ];
    for source in refused {
        assert!(!sink_takes_the_live_docker_settings(&source)?, "{source}");
    }
    assert!(sink_takes_the_live_docker_settings("pub fn other() {}").is_err());
    Ok(())
}
