use crate::support::{captured_logs, scoped_logging};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_linux::cursor::open_state_dir;
use agent_linux::docker_logs::{docker_round, log_counts, store_cursor, DIR_FLAGS};
use agent_linux::docker_names::{
    config_judged, count_keys, fault_counts, label_of, next_names, open_config, parse_names, read_bounded, read_names, NamesFault, CONFIG_FILE,
    MAX_CONFIG_BYTES, MAX_LABELS,
};
use agent_linux::model::{DockerCounts, DockerEnv, DockerHeld, DockerLogsSettings, DockerNames};
use rustix::fs::{open, Mode};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const ID_CHARS: usize = 64;


const REFRESH_ROUNDS: u32 = 30;


const CONFIG_CAP: u64 = 1_048_576;


pub const SECRET: &str = "SECRETMARK";


const OVER_BYTES: usize = 300;


const OVER_CHARS: usize = 65;


const LABEL_FLOOD: usize = 100_000;


pub const LABEL_EDGE: usize = 257;


const BIG_FILE: u64 = 2_097_152;


const BIG_SPOOL: u64 = 100_000_000;


const LINE_LIMIT: usize = 100_000;


const FIFO_MODE: u32 = 0o010_644;


const FILE_MODE: u32 = 0o100_600;


const TWO: u64 = 2;


const THREE: u64 = 3;


const PAIR: usize = 2;


const SHARED_LINKS: u64 = 2;


const NOT_UTF8: [u8; PAIR] = [0xff, 0xfe];


const NOBODY: u32 = 65_534;


const STORED_DEVICE: u64 = 7;


const OTHER_DEVICE: u64 = 8;


const REGULAR: (u32, u32) = (0, 0);


const COMPOSE_SERVICE: &str = r#""com.docker.compose.service":"api""#;


struct Rig {
    dir: TempDir,
    env: DockerEnv,
    containers: PathBuf,
}


struct Served {
    total: Arc<AtomicU64>,
    left: u64,
}


struct Failing;


impl Read for Served {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        buffer.iter_mut().take(count).for_each(|byte| *byte = b' ');
        self.left -= count as u64;
        self.total.fetch_add(count as u64, Ordering::SeqCst);
        Ok(count)
    }
}


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let containers = dir.path().join("containers");
    fs::create_dir(&containers)?;
    let env = DockerEnv {
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        cursor_file: dir.path().join("cursor.docker-cursor"),
        state: Arc::new(state),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: None,
        store: store_cursor,
        read_names,
    };
    Ok(Rig { dir, env, containers })
}


fn enabled(rig: &Rig) -> DockerLogsSettings {
    DockerLogsSettings {
        enabled: true,
        containers_dir: rig.containers.clone(),
        ..DockerLogsSettings::default()
    }
}


pub fn id_of(letter: char) -> String {
    letter.to_string().repeat(ID_CHARS)
}


fn line(number: usize) -> String {
    format!(r#"{{"log":"hello {number}\n","stream":"stdout","time":"2026-12-20T21:32:06.123456789Z"}}"#)
}


pub fn config(id: &str, name: &str, labels: &str) -> String {
    format!(r#"{{"ID":"{id}","Name":{name},"Config":{{"Env":["PASSWORD={SECRET}"],"Labels":{labels}}},"Path":"sleep"}}"#)
}


fn container(rig: &Rig, id: &str, text: &str) -> io::Result<PathBuf> {
    container_in(&rig.containers, id, text)
}


pub fn container_in(containers: &Path, id: &str, text: &str) -> io::Result<PathBuf> {
    let directory = containers.join(id);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(format!("{id}-json.log")), format!("{}\n", line(0)))?;
    let path = directory.join(CONFIG_FILE);
    fs::write(&path, text)?;
    Ok(path)
}


fn directory_handle(path: &Path) -> Result<OwnedFd, Box<dyn std::error::Error>> {
    Ok(open(path, DIR_FLAGS, Mode::empty())?)
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(&rig.env.spool)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?)
}


fn pointer(event: &Value, path: &str) -> Option<String> {
    event.pointer(path).and_then(|text| text.as_str()).map(str::to_owned)
}


fn parsed(text: &str, id: &str) -> Result<(DockerNames, DockerCounts), Box<dyn std::error::Error>> {
    parse_names(text.as_bytes(), id).map_err(|fault| format!("{fault:?}").into())
}


fn round(rig: &Rig, held: Option<DockerHeld>) -> Result<(DockerCounts, DockerHeld), Box<dyn std::error::Error>> {
    let done = docker_round(&rig.env, &enabled(rig), BIG_SPOOL, held)?;
    Ok((done.counts, done.held))
}


#[test]
fn the_measured_shapes_give_their_names() -> TestResult {
    let id = id_of('a');
    let cases = [
        ("web", r#""/web""#, "{}", Some("web"), None),
        ("random", r#""/reverent_curran""#, "{}", Some("reverent_curran"), None),
        (
            "compose",
            r#""/demo-api-1""#,
            &format!("{{{COMPOSE_SERVICE},\"com.docker.compose.project\":\"demo\"}}"),
            Some("demo-api-1"),
            Some("api"),
        ),
        ("null labels", r#""/web""#, "null", Some("web"), None),
        ("no slash", r#""web""#, "{}", Some("web"), None),
        ("two slashes", r#""//x""#, "{}", Some("/x"), None),
        ("empty", r#""""#, "{}", None, None),
        (
            "nested labels",
            r#""/web""#,
            &format!(r#"{{"a":{{"b":[1,{{"c":2}}]}},"k\\":"x:y",{COMPOSE_SERVICE}}}"#),
            Some("web"),
            Some("api"),
        ),
    ];
    for (label, name, labels, container_name, service_name) in cases {
        let (names, counts) = parsed(&config(&id, name, labels), &id)?;
        assert_eq!(
            (names.container.as_deref(), names.service.as_deref()),
            (container_name, service_name),
            "{label}"
        );
        assert_eq!(counts, DockerCounts::default(), "{label}");
        assert_eq!(names.age, 0);
    }
    Ok(())
}


#[test]
fn a_file_without_labels_or_config_gives_a_name_alone() -> TestResult {
    let id = id_of('a');
    let bare = format!(r#"{{"ID":"{id}","Name":"/web"}}"#);
    let nulled = format!(r#"{{"ID":"{id}","Name":"/web","Config":null}}"#);
    let unlabelled = format!(r#"{{"ID":"{id}","Name":"/web","Config":{{"Env":[]}}}}"#);
    for text in [bare, nulled, unlabelled] {
        let (names, counts) = parsed(&text, &id)?;
        assert_eq!(names.container.as_deref(), Some("web"));
        assert_eq!((names.service, counts), (None, DockerCounts::default()));
    }
    let nameless = format!(r#"{{"ID":"{id}"}}"#);
    assert_eq!(parsed(&nameless, &id)?.0.container, None);
    Ok(())
}


#[test]
fn an_unsafe_or_long_value_is_none_and_counted_never_repaired() -> TestResult {
    let id = id_of('a');
    let long_bytes = format!("\"/{}\"", "a".repeat(OVER_BYTES));
    let long_chars = format!("\"/{}\"", "a".repeat(OVER_CHARS));
    let names = [
        r#""/\u001b[31mx""#,
        r#""/a\nb""#,
        r#""/\u202eevil""#,
        r#""/a\u3164""#,
        long_bytes.as_str(),
        long_chars.as_str(),
    ];
    for name in names {
        let (kept1, counts1) = parsed(&config(&id, name, "{}"), &id)?;
        assert_eq!((kept1.container, counts1.names_refused), (None, 1), "{name}");
    }
    let hostile_service = r#"{"com.docker.compose.service":"a\u001bb"}"#;
    let (kept2, counts2) = parsed(&config(&id, r#""/web""#, hostile_service), &id)?;
    assert_eq!((kept2.container.as_deref(), kept2.service, counts2.names_refused), (Some("web"), None, 1));
    let object_service = r#"{"com.docker.compose.service":{"a":1}}"#;
    let (kept3, counts3) = parsed(&config(&id, r#""/web""#, object_service), &id)?;
    assert_eq!((kept3.container.as_deref(), kept3.service, counts3.names_refused), (Some("web"), None, 1));
    assert_eq!(label_of(Some("a".repeat(OVER_CHARS).as_str())), (None, 1));
    assert_eq!(label_of(Some("")), (None, 0));
    assert_eq!(label_of(None), (None, 0));
    Ok(())
}


#[test]
fn a_file_for_another_container_or_a_broken_one_is_a_named_fault() -> TestResult {
    let id = id_of('a');
    let other = id_of('b');
    assert_eq!(
        parse_names(config(&other, r#""/web""#, "{}").as_bytes(), &id).err(),
        Some(NamesFault::Mismatch)
    );
    assert_eq!(parse_names(br#"{"Name":"/web"}"#, &id).err(), Some(NamesFault::Mismatch));
    let doubled = format!(r#"{{"ID":"{id}","Name":"/web","Name":"/other"}}"#);
    assert_eq!(parse_names(doubled.as_bytes(), &id).err(), Some(NamesFault::BadJson));
    let numeric = format!(r#"{{"ID":"{id}","Name":7}}"#);
    assert_eq!(parse_names(numeric.as_bytes(), &id).err(), Some(NamesFault::BadJson));
    assert_eq!(parse_names(b"[1]", &id).err(), Some(NamesFault::BadJson));
    assert_eq!(parse_names(&NOT_UTF8, &id).err(), Some(NamesFault::BadJson));
    let config_text = format!(r#"{{"ID":"{id}","Name":"/web","Config":"text"}}"#);
    let (names1, counts1) = parsed(&config_text, &id)?;
    assert_eq!((names1.container.as_deref(), counts1.names_bad_json), (Some("web"), 1));
    let labels_text = config(&id, r#""/web""#, r#""text""#);
    let (names2, counts2) = parsed(&labels_text, &id)?;
    assert_eq!(
        (names2.container.as_deref(), names2.service, counts2.names_bad_json),
        (Some("web"), None, 1)
    );
    Ok(())
}


#[test]
fn labels_are_counted_before_any_is_built() -> TestResult {
    let id = id_of('a');
    let entries = |count: usize| (0..count).map(|number| format!(r#""k{number}":"v""#)).collect::<Vec<_>>();
    let at_cap = format!("{{{},{COMPOSE_SERVICE}}}", entries(MAX_LABELS - 1).join(","));
    let (kept1, counts1) = parsed(&config(&id, r#""/web""#, &at_cap), &id)?;
    assert_eq!((kept1.service.as_deref(), counts1.names_too_many_labels), (Some("api"), 0));
    let over = format!("{{{},{COMPOSE_SERVICE}}}", entries(MAX_LABELS).join(","));
    assert_eq!(count_keys(&over), LABEL_EDGE);
    let (kept2, counts2) = parsed(&config(&id, r#""/web""#, &over), &id)?;
    assert_eq!(
        (kept2.container.as_deref(), kept2.service, counts2.names_too_many_labels),
        (Some("web"), None, 1)
    );
    let repeated = format!("{{{}}}", vec![r#""same":"v""#; MAX_LABELS + 1].join(","));
    let (kept3, counts3) = parsed(&config(&id, r#""/web""#, &repeated), &id)?;
    assert_eq!((kept3.service, counts3.names_too_many_labels), (None, 1));
    let flood = format!("{{{}}}", vec![r#""k":1"#; LABEL_FLOOD].join(","));
    assert!(flood.len() < usize::try_from(MAX_CONFIG_BYTES)?);
    let (kept4, counts4) = parsed(&config(&id, r#""/web""#, &flood), &id)?;
    assert_eq!((kept4.service, counts4.names_too_many_labels), (None, 1));
    Ok(())
}


#[test]
fn the_key_counter_follows_strings_escapes_and_nesting() -> TestResult {
    assert_eq!(count_keys("{}"), 0);
    assert_eq!(count_keys("null"), 0);
    assert_eq!(count_keys(r#"{"a":1,"b":2}"#), PAIR);
    assert_eq!(count_keys(r#"{"a:b":"c:d","e":":"}"#), PAIR);
    assert_eq!(count_keys(r#"{"a\"":"x:\":y","b":1}"#), PAIR);
    assert_eq!(count_keys(r#"{"a\\":1,"b":2}"#), PAIR);
    assert_eq!(count_keys(r#"{"a\":b":1,"c":2}"#), PAIR);
    assert_eq!(count_keys(r#"{"a\\\":b":1,"c":2}"#), PAIR);
    assert_eq!(count_keys(r#"{"a":{"b":1,"c":{"d":2}},"e":[{"f":1},2]}"#), PAIR);
    assert_eq!(count_keys(r#"{"a":"{","b":"]"}"#), PAIR);
    Ok(())
}


#[test]
fn the_env_is_never_read_into_names_counts_or_errors() -> TestResult {
    let id = id_of('a');
    let (names, counts) = parsed(&config(&id, r#""/web""#, "{}"), &id)?;
    assert!(!format!("{names:?}{counts:?}").contains(SECRET));
    let fault1 = parse_names(config(&id_of('b'), r#""/web""#, "{}").as_bytes(), &id)
        .err()
        .ok_or("no fault1")?;
    assert!(!format!("{fault1:?}{:?}", fault_counts(fault1)).contains(SECRET));
    let torn = format!(r#"{{"ID":"{id}","Name":"/web","Config":{{"Env":["PASSWORD={SECRET}"],"Labels":}}}}"#);
    let fault2 = parse_names(torn.as_bytes(), &id).err().ok_or("no fault")?;
    assert!(!format!("{fault2:?}").contains(SECRET));
    Ok(())
}


#[test]
fn a_read_is_cut_at_the_cap_whatever_the_stream_holds() -> TestResult {
    let total = Arc::new(AtomicU64::new(0));
    let big = Served {
        total: Arc::clone(&total),
        left: BIG_FILE,
    };
    assert_eq!(read_bounded(big, MAX_CONFIG_BYTES).err(), Some(NamesFault::TooBig));
    assert_eq!(total.load(Ordering::SeqCst), MAX_CONFIG_BYTES + 1);
    let exact = Served {
        total: Arc::new(AtomicU64::new(0)),
        left: MAX_CONFIG_BYTES,
    };
    let read = read_bounded(exact, MAX_CONFIG_BYTES).map_err(|fault| format!("{fault:?}"))?;
    assert_eq!(read.len() as u64, MAX_CONFIG_BYTES);
    assert_eq!(read_bounded(Failing, MAX_CONFIG_BYTES).err(), Some(NamesFault::Unreadable));
    Ok(())
}


#[test]
fn the_handle_is_judged_on_kind_owner_links_device_and_size() -> TestResult {
    assert_eq!(config_judged(FILE_MODE, REGULAR, 1, (STORED_DEVICE, STORED_DEVICE), CONFIG_CAP), Ok(()));
    assert_eq!(config_judged(FILE_MODE, (NOBODY, NOBODY), 1, (STORED_DEVICE, STORED_DEVICE), 1), Ok(()));
    assert_eq!(
        config_judged(FIFO_MODE, REGULAR, 1, (STORED_DEVICE, STORED_DEVICE), 1),
        Err(NamesFault::Unreadable)
    );
    assert_eq!(
        config_judged(FILE_MODE, (NOBODY, 0), 1, (STORED_DEVICE, STORED_DEVICE), 1),
        Err(NamesFault::Unreadable)
    );
    assert_eq!(
        config_judged(FILE_MODE, REGULAR, SHARED_LINKS, (STORED_DEVICE, STORED_DEVICE), 1),
        Err(NamesFault::Unreadable)
    );
    assert_eq!(
        config_judged(FILE_MODE, REGULAR, 1, (STORED_DEVICE, OTHER_DEVICE), 1),
        Err(NamesFault::Unreadable)
    );
    assert_eq!(
        config_judged(FILE_MODE, REGULAR, 1, (STORED_DEVICE, STORED_DEVICE), CONFIG_CAP + 1),
        Err(NamesFault::TooBig)
    );
    Ok(())
}


#[test]
fn a_read_from_the_directory_handle_is_counted_by_its_word() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let path = container(&rig, &id, &config(&id, r#""/web""#, "{}"))?;
    let directory = directory_handle(&rig.containers.join(&id))?;
    let (names1, counts1) = read_names(&directory, &id);
    assert_eq!((names1.container.as_deref(), counts1), (Some("web"), DockerCounts::default()));
    assert!(open_config(&directory).is_ok());
    fs::write(&path, config(&id_of('b'), r#""/web""#, "{}"))?;
    assert_eq!(read_names(&directory, &id).1.names_mismatch, 1);
    fs::write(&path, "{")?;
    assert_eq!(read_names(&directory, &id).1.names_bad_json, 1);
    File::create(&path)?.set_len(BIG_FILE)?;
    let (names2, counts2) = read_names(&directory, &id);
    assert_eq!((names2, counts2.names_too_big), (DockerNames::default(), 1));
    fs::remove_file(&path)?;
    assert_eq!(read_names(&directory, &id).1.names_unreadable, 1);
    fs::create_dir(&path)?;
    assert_eq!(read_names(&directory, &id).1.names_unreadable, 1);
    Ok(())
}


#[test]
fn a_symlinked_or_shared_configuration_is_never_read() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let path = container(&rig, &id, "")?;
    let elsewhere = rig.dir.path().join("elsewhere.json");
    fs::write(&elsewhere, config(&id, r#""/stolen""#, "{}"))?;
    fs::remove_file(&path)?;
    symlink(&elsewhere, &path)?;
    let directory = directory_handle(&rig.containers.join(&id))?;
    let (names, counts) = read_names(&directory, &id);
    assert_eq!((names, counts.names_unreadable), (DockerNames::default(), 1));
    fs::remove_file(&path)?;
    fs::hard_link(&elsewhere, &path)?;
    assert_eq!(read_names(&directory, &id).1.names_unreadable, 1);
    Ok(())
}


#[test]
fn the_names_reach_the_spool_and_the_secret_reaches_nothing() -> TestResult {
    let rig = rig()?;
    let (first, second, third) = (id_of('a'), id_of('b'), id_of('c'));
    container(&rig, &first, &config(&first, r#""/demo-api-1""#, &format!("{{{COMPOSE_SERVICE}}}")))?;
    container(&rig, &second, &config(&second, r#""/web""#, "{}"))?;
    container(
        &rig,
        &third,
        &config(&third, r#""/\u001b[31mx""#, r#"{"com.docker.compose.service":"a\u001bb"}"#),
    )?;
    let mut done = None;
    let logs = captured_logs(|| done = Some(round(&rig, None).map(|(found, _held)| found).map_err(|error| error.to_string())))?;
    let counts = done.ok_or("no round")??;
    assert_eq!(counts.spooled, THREE);
    assert_eq!(counts.names_refused, TWO);
    let events = spooled(&rig)?;
    let of = |id: &str| events.iter().find(|event| pointer(event, "/container/id").as_deref() == Some(id));
    let named = of(&first).ok_or("no first")?;
    assert_eq!(pointer(named, "/container/name").as_deref(), Some("demo-api-1"));
    assert_eq!(pointer(named, "/service/name").as_deref(), Some("api"));
    let plain = of(&second).ok_or("no second")?;
    assert_eq!(pointer(plain, "/container/name").as_deref(), Some("web"));
    assert_eq!(plain.pointer("/service"), None);
    let refused = of(&third).ok_or("no third")?;
    assert_eq!((refused.pointer("/container/name"), refused.pointer("/service")), (None, None));
    let everything = format!("{}{logs}{counts:?}", fs::read_to_string(&rig.env.spool)?);
    assert!(!everything.contains(SECRET));
    assert!(!everything.contains("stolen"));
    Ok(())
}


#[test]
fn a_big_file_leaves_the_logs_flowing_without_names() -> TestResult {
    let rig = rig()?;
    let id = id_of('a');
    let path = container(&rig, &id, "")?;
    File::create(&path)?.set_len(BIG_FILE)?;
    let (counts, _held) = round(&rig, None)?;
    assert_eq!((counts.spooled, counts.names_too_big), (1, 1));
    let events = spooled(&rig)?;
    let event = events.first().ok_or("no event")?;
    assert_eq!(pointer(event, "/container/id").as_deref(), Some(id.as_str()));
    assert_eq!(event.pointer("/container/name"), None);
    Ok(())
}


#[test]
fn names_are_read_again_every_refresh_round_and_a_failure_blanks_them() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let path = container(&rig, &id, &config(&id, r#""/web""#, "{}"))?;
    let log = rig.containers.join(&id).join(format!("{id}-json.log"));
    let mut held = None;
    let mut seen = Vec::new();
    for number in 1..=REFRESH_ROUNDS {
        let (_counts, kept1) = round(&rig, held)?;
        held = Some(kept1);
        if number == 1 {
            fs::write(&path, config(&id, r#""/web2""#, "{}"))?;
        }
        let mut file = OpenOptions::new().append(true).open(&log)?;
        writeln!(file, "{}", line(usize::try_from(number)?))?;
        seen.push(number);
    }
    let (_counts, kept2) = round(&rig, held)?;
    let names: Vec<Option<String>> = spooled(&rig)?.iter().map(|event| pointer(event, "/container/name")).collect();
    assert_eq!(names.len(), seen.len() + 1);
    assert_eq!(names.first().cloned().flatten().as_deref(), Some("web"));
    assert_eq!(names.get(seen.len() - PAIR).cloned().flatten().as_deref(), Some("web"));
    assert_eq!(names.get(seen.len() - 1).cloned().flatten().as_deref(), Some("web2"));
    assert_eq!(names.last().cloned().flatten().as_deref(), Some("web2"));
    let entry = kept2.followers.values().next().ok_or("not followed")?;
    assert_eq!(entry.names.container.as_deref(), Some("web2"));
    Ok(())
}


#[test]
fn the_names_age_by_one_and_a_refresh_failure_leaves_them_empty() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let id = id_of('a');
    let path = container(&rig, &id, &config(&id, r#""/web""#, "{}"))?;
    let directory = directory_handle(&rig.containers.join(&id))?;
    let prior = DockerNames {
        container: Some("old".to_owned()),
        service: Some("old".to_owned()),
        whole: true,
        age: 1,
    };
    let (young, counts1) = next_names(&directory, &id, prior.clone());
    assert_eq!(
        (young.age, young.container.as_deref(), counts1),
        (TWO as u32, Some("old"), DockerCounts::default())
    );
    let due = DockerNames {
        age: REFRESH_ROUNDS - 1,
        ..prior
    };
    let (fresh, _counts) = next_names(&directory, &id, due.clone());
    assert_eq!((fresh.container.as_deref(), fresh.service, fresh.age), (Some("web"), None, 0));
    fs::remove_file(&path)?;
    let (blank, counts2) = next_names(&directory, &id, due);
    assert_eq!((blank, counts2.names_unreadable), (DockerNames::default(), 1));
    Ok(())
}


#[test]
fn a_name_fault_is_one_warning_of_numbers() -> TestResult {
    let counts = DockerCounts {
        names_refused: PAIR as u64,
        names_too_many_labels: 1,
        ..DockerCounts::default()
    };
    let logs = captured_logs(|| log_counts(&counts))?;
    assert!(logs.contains("docker names refused") && logs.contains("docker names unread"));
    assert!(logs.contains("refused=2"));
    let quiet = captured_logs(|| log_counts(&DockerCounts::default()))?;
    assert!(!quiet.contains("names"));
    Ok(())
}


#[test]
fn each_name_count_alone_is_logged() -> TestResult {
    let alone = [
        DockerCounts {
            names_unreadable: 1,
            ..DockerCounts::default()
        },
        DockerCounts {
            names_too_big: 1,
            ..DockerCounts::default()
        },
        DockerCounts {
            names_bad_json: 1,
            ..DockerCounts::default()
        },
        DockerCounts {
            names_mismatch: 1,
            ..DockerCounts::default()
        },
        DockerCounts {
            names_too_many_labels: 1,
            ..DockerCounts::default()
        },
        DockerCounts {
            names_refused: 1,
            ..DockerCounts::default()
        },
    ];
    for counts in alone {
        let logs = captured_logs(|| log_counts(&counts))?;
        assert!(
            logs.contains("docker names refused") && logs.contains("docker names unread"),
            "{counts:?}"
        );
    }
    Ok(())
}
