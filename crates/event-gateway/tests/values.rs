//! The count of an event's values, taken from its bytes before they are decoded, and what a line over the bound costs and says.


mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::model::Identity;
use agent_channel::proto::EventBatch;
use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use event_gateway::error::GatewayError;
use event_gateway::model::{Gateway, GatewaySettings, RefusalCounts};
use event_gateway::publish::{count_values, forced_payload, log_summary, outgoing_events, publish_batch, refusal_counts, MAX_EVENT_VALUES};
use event_gateway::session::new_gateway;
use event_gateway::settings::open_settings;
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub};
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::iter::successors;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::{tempdir, TempDir};
use tracing::subscriber::{set_default, DefaultGuard};
use tracing::Dispatch;


const BOUND: usize = 4096;


/// The object, its list and its tenant: the three values beside the numbers of `line_of`.
const VALUES_AROUND: usize = 3;


const SEQUENCE: u64 = 7;


const TWO: usize = 2;


const MIB: usize = 1_048_576;


const LONG_TEXT: usize = 900_000;


const MARKER: &str = "MARKER-51ad";


const GENERATED_LINES: u64 = 20_000;


/// Of the generated lines, how many at least must be of each sort for the comparison to mean something.
const ENOUGH: usize = 2000;


const ROUNDS: usize = 8;


const CHILDREN: u64 = 4;


const DEPTH: usize = 64;


const SEED_STEP: u64 = 0x9E37_79B9_7F4A_7C15;


const MIX: u64 = 0xBF58_476D_1CE4_E5B9;


const HIGH_BITS: u32 = 32;


/// Texts whose marks count for nothing, and plain scalars.
const LEAVES: [&str; 12] = [
    "0",
    "-1.5e3",
    "true",
    "null",
    "\"\"",
    "\",{[]}\"",
    "\"\\\"\"",
    "\"\\\",\"",
    "\"\\\\\"",
    "\"[\\\\\\\"{\"",
    "\"\\u0022,\"",
    "\"\u{e9}\\n:\"",
];


/// No two decode to the same key.
const KEYS: [&str; 5] = ["\"\"", "\"a\"", "\",\"", "\"{\\\"[\"", "\"\\\\\""];


const MOUNTS: usize = 64;


/// The largest event of the agents: more values than this, so a bound that small refuses an honest line.
const HONEST_VALUES: usize = 400;


const MOUNT_BYTES: u64 = 512_110_190_592;


/// The largest snapshot of `ecs-normalise`.
const SYSMON: &str = include_str!("../../ecs-normalise/tests/snapshots/sysmon_1.json");


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Capture, DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let kept = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = kept.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (kept, set_default(subscriber))
}


fn taken(kept: &Capture) -> Result<String, Box<dyn Error + Send + Sync>> {
    let bytes = std::mem::take(&mut *kept.0.lock().map_err(|error| error.to_string())?);
    Ok(String::from_utf8(bytes)?)
}


fn warnings(logs: &str) -> Vec<&str> {
    logs.lines().filter(|line| line.contains(" WARN ")).collect()
}


fn agent() -> Identity {
    Identity {
        tenant: "tenant-a".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn batch(lines: &[&str]) -> EventBatch {
    EventBatch {
        sequence: SEQUENCE,
        ecs_json: lines.join("\n").into_bytes(),
        ..EventBatch::default()
    }
}


/// A line of exactly `values` values, already in the form the gateway writes.
fn line_of(values: usize) -> String {
    format!("{{\"a\":[{}],\"tenant\":\"tenant-a\"}}", vec!["0"; values - VALUES_AROUND].join(","))
}


/// A line far over the bound that would be recognised in a log.
fn hostile() -> String {
    format!("{{\"{MARKER}\":[{}]}}", vec!["{\"\":0}"; BOUND].join(","))
}


struct Rig {
    _dir: TempDir,
    stub: Stub,
    gateway: Gateway,
}


fn rig() -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |_| ())?;
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(&path, format!("nats_url: \"nats://127.0.0.1:{}\"\n", stub.port))?;
    let log = genesis_log(io::sink());
    let engine = open_settings(
        path.clone(),
        Box::new(move |entry| append(&log, entry)),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
    )?;
    Ok(Rig {
        _dir: dir,
        stub,
        gateway: new_gateway(Arc::new(engine)),
    })
}


/// The message id and the payload of each published event, in the order of the ids; the connections of the stub are closed.
fn published(rig: &Rig, count: usize) -> Result<Vec<(String, String)>, Box<dyn Error + Send + Sync>> {
    wait_until(&rig.stub, |state| state.published.len() == count)?;
    kill_connections(&rig.stub);
    let mut sent: Vec<(String, String)> = lock(&rig.stub.hub)
        .published
        .iter()
        .filter(|event| event.subject == "events.tenant-a")
        .map(|event| {
            let id = event
                .headers
                .lines()
                .find_map(|line| line.strip_prefix("Nats-Msg-Id: "))
                .unwrap_or("none");
            (id.to_owned(), String::from_utf8_lossy(&event.payload).into_owned())
        })
        .collect();
    sent.sort();
    Ok(sent)
}


/// Each line beside the marks that must be counted in it.
#[test]
fn the_count_is_one_for_the_root_and_one_for_each_mark_outside_a_text() -> TestResult {
    for (line, marks) in [
        ("", ""),
        ("0", ""),
        ("{}", "{"),
        ("{\"a\":1}", "{"),
        ("{\"a\":[1,2,{\"b\":[]}]}", "{[,,{["),
        ("[[],[]]", "[[,["),
        ("{ \"a\" : [ 1 ,\r\t 2 ] }", "{[,"),
        ("[[[", "[[["),
        ("{{", "{{"),
        (",,", ",,"),
        ("{\"a\":\",{[\"}", "{"),
        ("{\"a\":\",{[\",\"b\":1}", "{,"),
        ("{\"a\":\"\\\",\",\"b\":1}", "{,"),
        ("{\"a\":\"\\\\\",\"b\":1}", "{,"),
        ("{\"a\":\"\\\\\\\",[\",\"b\":1}", "{,"),
        ("{\"a\":\"\\u0022,\",\"b\":1}", "{,"),
        ("\\\",\",[", ",["),
        ("\\,", ","),
        ("{\"a\":\"never closed ,,,{{{", "{"),
    ] {
        assert_eq!(count_values(line.as_bytes())?, 1 + marks.len(), "{line}");
    }
    Ok(())
}


/// A fixed sequence that looks random; the same on every run.
fn draw(state: &mut u64, below: u64) -> Result<usize, Box<dyn Error + Send + Sync>> {
    *state = state.wrapping_add(SEED_STEP);
    let mixed = (*state ^ (*state >> HIGH_BITS)).wrapping_mul(MIX);
    Ok(usize::try_from((mixed >> HIGH_BITS) % below)?)
}


/// A piece of JSON text, and whether the count of its marks should be exact: no empty container and no key given twice.
#[derive(Clone)]
struct Piece {
    text: String,
    exact: bool,
}


/// A list or an object of up to three members, each a leaf or a piece made before.
fn wrapped(state: &mut u64, made: &[Piece], object: bool) -> Result<Piece, Box<dyn Error + Send + Sync>> {
    let mut members = Vec::new();
    let mut keys = Vec::new();
    let mut exact = true;
    for _ in 0..draw(state, CHILDREN)? {
        let place = draw(state, u64::try_from(LEAVES.len() + made.len())?)?;
        let leaf = LEAVES.get(place).map(|text| Piece {
            text: (*text).to_owned(),
            exact: true,
        });
        let member = leaf.or_else(|| made.get(place - LEAVES.len()).cloned()).ok_or("no such piece")?;
        let key = KEYS.get(draw(state, u64::try_from(KEYS.len())?)?).ok_or("no such key")?;
        exact = exact && member.exact && !(object && keys.contains(key));
        keys.push(*key);
        members.push(if object { format!("{key} : {}", member.text) } else { member.text });
    }
    let (open, close) = if object { ("{", "}") } else { ("[", "]") };
    Ok(Piece {
        text: format!("{open}{}{close}", members.join(", ")),
        exact: exact && !members.is_empty(),
    })
}


fn generated(state: &mut u64) -> Result<Piece, Box<dyn Error + Send + Sync>> {
    let mut made = Vec::new();
    for _ in 0..ROUNDS {
        let object = draw(state, CHILDREN)? > 1;
        made.push(wrapped(state, &made, object)?);
    }
    wrapped(state, &made, true)
}


fn children(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(fields) => fields.values().collect(),
        _ => Vec::new(),
    }
}


/// The values of a parsed tree, the root included, level by level.
fn built(tree: &Value) -> usize {
    successors(Some(vec![tree]), |level| Some(level.iter().flat_map(|value| children(value)).collect()))
        .take(DEPTH)
        .map(|level: Vec<&Value>| level.len())
        .sum()
}


#[test]
fn the_count_is_never_below_what_is_built_and_equal_without_empty_containers_or_equal_keys() -> TestResult {
    let mut state = 1;
    let mut equal = 0;
    let mut above = 0;
    for _ in 0..GENERATED_LINES {
        let line = generated(&mut state)?;
        let wanted = built(&serde_json::from_str(&line.text)?);
        let count = count_values(line.text.as_bytes())?;
        assert!(count >= wanted, "{count} < {wanted} for {}", line.text);
        assert!(!line.exact || count == wanted, "{count} != {wanted} for {}", line.text);
        equal += usize::from(line.exact);
        above += usize::from(count > wanted);
    }
    assert!(equal > ENOUGH && above > ENOUGH, "{equal} exact lines, {above} above");
    Ok(())
}


#[test]
fn every_prefix_of_a_line_has_a_count_that_never_falls() -> TestResult {
    for line in ["{\"a\":[1,2,{\"b\":[]}]}", "{\"a\":\"\\\"\\\\\",\"\\u00e9\":{\"\":[[],\",\"]}}", SYSMON] {
        let mut last = 1;
        for end in 0..=line.len() {
            let count = count_values(line.as_bytes().get(..end).ok_or("no such prefix")?)?;
            assert!(count == last || count == last + 1, "{line} cut at {end}");
            last = count;
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_line_at_the_bound_is_published_as_before_and_one_value_more_is_refused() -> TestResult {
    assert_eq!(MAX_EVENT_VALUES, BOUND);
    let line = line_of(BOUND);
    assert_eq!((count_values(line.as_bytes())?, built(&serde_json::from_str(&line)?)), (BOUND, BOUND));
    let rig = rig()?;
    publish_batch(&rig.gateway, &agent(), &batch(&[&line])).await?;
    assert_eq!(published(&rig, 1)?, vec![("tenant-a:agent-1:7:0".to_owned(), line)]);
    let over = forced_payload(line_of(BOUND + 1).as_bytes(), "tenant-a");
    assert!(matches!(over, Err(GatewayError::TooManyValues { max: BOUND })));
    Ok(())
}


#[test]
fn the_count_comes_before_the_decode() -> TestResult {
    let line = format!("{} not json", line_of(BOUND + 1));
    assert!(matches!(
        forced_payload(line.as_bytes(), "tenant-a"),
        Err(GatewayError::TooManyValues { max: BOUND })
    ));
    let under = format!("{} not json", line_of(BOUND));
    assert!(matches!(
        forced_payload(under.as_bytes(), "tenant-a"),
        Err(GatewayError::NotAnObject { .. })
    ));
    Ok(())
}


#[test]
fn a_text_hides_its_marks_whatever_its_length_and_a_text_never_closed_builds_nothing() -> TestResult {
    let honest = format!("{{\"message\":\"{}\"}}", ",{[\\\"".repeat(LONG_TEXT / TWO / TWO));
    assert!(honest.len() > LONG_TEXT);
    assert!(forced_payload(honest.as_bytes(), "tenant-a").is_ok());
    let open = format!("{{\"a\":\"{}", ",".repeat(LONG_TEXT));
    let not_utf8 = [b"{\"a\":\"\xff".as_slice(), ",".repeat(LONG_TEXT).as_bytes(), b"\"}"].concat();
    for line in [open.as_bytes(), &not_utf8] {
        assert_eq!(count_values(line)?, TWO);
        assert!(matches!(forced_payload(line, "tenant-a"), Err(GatewayError::NotAnObject { .. })));
    }
    Ok(())
}


/// What `metrics_line` of the Linux agent writes with all the mounts its settings allow.
fn host_metrics() -> String {
    let per_mount: Vec<Value> = (0..MOUNTS)
        .map(|index| json!({"mountpoint": format!("/srv/volume-{index}"), "value": MOUNT_BYTES}))
        .collect();
    json!({
        "@timestamp": "2026-12-25T10:00:00Z",
        "event": {"kind": "metric", "category": ["host"], "type": ["info"], "dataset": "ostyr.host_metrics"},
        "host": {"boot_id": "b", "name": "h", "hostname": "h", "os": {"type": "linux", "platform": "ubuntu", "name": "Ubuntu", "version": "24.04"}},
        "metrics": {
            "system.cpu.utilization": 1, "system.memory.limit": 1, "system.memory.available": 1, "system.paging.limit": 1,
            "system.paging.free": 1, "system.cpu.load_average.1m": 1, "system.cpu.load_average.5m": 1, "system.cpu.load_average.15m": 1,
            "system.oom_kills": 1, "system.uptime": 1, "system.filesystem.limit": per_mount, "system.filesystem.free": per_mount,
            "system.network.interfaces_up": 1, "system.network.interfaces_down": 1, "system.network.receive_bytes": 1,
            "system.network.transmit_bytes": 1,
        },
        "metrics_omitted": 0,
        "metrics_failed": 0,
    })
    .to_string()
}


#[tokio::test]
async fn the_largest_events_of_the_agents_are_published() -> TestResult {
    let metrics = host_metrics();
    assert!(count_values(metrics.as_bytes())? > HONEST_VALUES);
    let rig = rig()?;
    publish_batch(&rig.gateway, &agent(), &batch(&[&metrics, SYSMON.trim()])).await?;
    assert_eq!(published(&rig, TWO)?.len(), TWO);
    assert_eq!(refusal_counts(&rig.gateway.refusals), RefusalCounts::default());
    Ok(())
}


#[tokio::test]
async fn a_hostile_line_is_refused_alone_named_and_counted_and_its_neighbours_are_published() -> TestResult {
    let rig = rig()?;
    let (kept, _guard) = capture();
    publish_batch(&rig.gateway, &agent(), &batch(&["{\"event\":0}", &hostile(), "{\"event\":2}"])).await?;
    let sent: Vec<String> = published(&rig, TWO)?.into_iter().map(|(id, _)| id).collect();
    assert_eq!(sent, vec!["tenant-a:agent-1:7:0".to_owned(), "tenant-a:agent-1:7:2".to_owned()]);
    let logs = taken(&kept)?;
    assert!(!logs.contains(MARKER), "{logs}");
    let told = warnings(&logs);
    assert_eq!(told.len(), 1, "{logs}");
    for part in [
        "events refused alone",
        "tenant=tenant-a agent=agent-1 sequence=7 malformed=0 too_large=0 too_many_values=1",
        "first=\"an event holds more than 4096 values\"",
    ] {
        assert!(logs.contains(part), "{part} not in {logs}");
    }
    let counts = log_summary(&rig.gateway.refusals);
    assert_eq!(
        counts,
        RefusalCounts {
            events_too_many_values: 1,
            ..RefusalCounts::default()
        }
    );
    assert!(taken(&kept)?.contains("events_too_many_values: 1"));
    Ok(())
}


#[tokio::test]
async fn a_batch_of_hostile_lines_only_is_acknowledged_with_one_warning_and_nothing_published() -> TestResult {
    let rig = rig()?;
    let (kept, _guard) = capture();
    publish_batch(&rig.gateway, &agent(), &batch(&[&hostile(), &hostile()])).await?;
    assert!(published(&rig, 0)?.is_empty());
    let logs = taken(&kept)?;
    assert_eq!(warnings(&logs).len(), 1, "{logs}");
    assert!(logs.contains("too_many_values=2"), "{logs}");
    assert_eq!(refusal_counts(&rig.gateway.refusals).events_too_many_values, u64::try_from(TWO)?);
    Ok(())
}


#[test]
fn a_line_with_too_many_values_pays_the_bytes_received() -> TestResult {
    for line in [hostile(), "[".repeat(BOUND)] {
        let plan = outgoing_events(&agent(), &batch(&[&line]), &GatewaySettings::default(), MIB)?;
        assert_eq!((plan.too_many_values, plan.not_an_object, plan.cost), (1, 0, u64::try_from(line.len())?));
    }
    Ok(())
}
