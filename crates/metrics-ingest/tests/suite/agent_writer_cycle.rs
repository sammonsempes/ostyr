use crate::agent_acks::Acks;
use crate::common::types::TestResult;
use cmdb::model::AssetKind;
use core_config::types::BoxError;
use metrics_ingest::agent_writer::{start_writer, sync_front, WriteReport};
use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::consume::{run_cycle, ConsumeReport};
use metrics_ingest::consumer_settings::{cmdb_state, metrics_view};
use metrics_ingest::insert::{Batch, InsertError};
use metrics_ingest::model::Limits;
use metrics_ingest::settings::MetricsSettings;
use metrics_ingest::types::{CmdbEngine, WriteFn};
use siem_ingest::model::{AckAction, Delivery, Wiring};
use siem_ingest::settings::IngestSettings;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;


const NOW: u64 = 1_790_230_470_084_404_000;


const GATE_GUARD: Duration = Duration::from_secs(5);


const AGENTS: usize = 3;


const EVENT: &str = r#"{"event":{"kind":"metric","dataset":"ostyr.host_metrics"},"host":{"name":"<script>"},"metrics":{"system.uptime":10}}"#;


const WINDOWS_LINE: &str =
    r#"{"event":{"kind":"metric","dataset":"ostyr.host_metrics"},"host":{"name":"pc-1","os":{"type":"windows"}},"metrics":{"system.uptime":10}}"#;


const LINUX_LINE: &str =
    r#"{"event":{"kind":"metric","dataset":"ostyr.host_metrics"},"host":{"name":"web-1","os":{"type":"linux"}},"metrics":{"system.uptime":10}}"#;


fn held<Item>(mutex: &Mutex<Item>) -> MutexGuard<'_, Item> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn delivery(index: usize) -> Delivery {
    Delivery {
        subject: "events.a".to_owned(),
        payload: EVENT.as_bytes().to_vec(),
        token: u64::try_from(index).unwrap_or(u64::MAX),
        message_ids: vec![format!("a:agent-{index}:1:0")],
        stored_nanos: Some(NOW),
        stream_sequence: None,
    }
}


fn bus(deliveries: Vec<Delivery>) -> (Wiring, Acks) {
    let acks: Acks = Arc::default();
    let log = Arc::clone(&acks);
    let mut queue = Some(deliveries);
    let wiring = Wiring {
        fetch: Box::new(move |_| Ok(queue.take().into_iter().flatten().collect())),
        ack: Box::new(move |token, action| {
            held(&log).push((token, action));
            Ok(())
        }),
        dead_letter: Box::new(|_, _, _| Err(BoxError::from("no dead letters here"))),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    (wiring, acks)
}


fn stalled_write(gate: Receiver<()>, timed_out: Arc<AtomicBool>) -> Box<WriteFn> {
    let receiver = Mutex::new(gate);
    Box::new(move |_, _, _, _| {
        if held(&receiver).recv_timeout(GATE_GUARD).is_err() && !timed_out.swap(true, Ordering::SeqCst) {
            tracing::info!("the gate guard expired");
        }
        Ok(WriteReport::default())
    })
}


fn engine() -> Result<Arc<CmdbEngine>, Box<dyn std::error::Error>> {
    let pg = core_pg::settings::parse_settings("host: db\ndatabase: o\nuser: u\npassword_file: /p\nca_file: /c\n", "pg.yaml")?;
    let log = core_audit::log::genesis_log(io::sink());
    let context = core_config::reload::ReloadContext {
        actor_id: "t".to_owned(),
        tenant: "all".to_owned(),
        module: "m".to_owned(),
        target: "t".to_owned(),
        origin: "r".to_owned(),
    };
    let opened = core_config::reload::open_engine(
        Box::new(move || Ok(Some(pg.clone()))),
        cmdb_state,
        Vec::new(),
        Box::new(move |entry| core_audit::log::append(&log, entry)),
        context,
    )?;
    Ok(Arc::new(opened))
}


fn recording() -> (Box<metrics_ingest::types::StoreFn>, Arc<Mutex<usize>>) {
    let rows: Arc<Mutex<usize>> = Arc::default();
    let log = Arc::clone(&rows);
    let send = move |_: &MetricsSettings, batches: &[Batch]| -> Result<usize, InsertError> {
        *held(&log) += batches.len();
        Ok(batches.len())
    };
    (Box::new(send), rows)
}


#[test]
fn a_stalled_cmdb_worker_never_delays_the_store_or_the_acknowledgements() -> TestResult {
    let (release, gate) = channel();
    let timed_out = Arc::new(AtomicBool::new(false));
    let cmdb = engine()?;
    let (mut front, handle) = start_writer(Arc::clone(&cmdb), stalled_write(gate, Arc::clone(&timed_out)), Arc::new(|| 0), 1)?;
    sync_front(&mut front, &core_config::reload::current_config(&cmdb));
    let (mut wiring, acks) = bus((1..=AGENTS).map(delivery).collect());
    let ingest = IngestSettings::default();
    let metrics = metrics_view(&ingest, &Limits::default());
    let (send, batches) = recording();
    let report: ConsumeReport = run_cycle(
        &mut wiring,
        (&ingest, &metrics),
        (&mut CardinalityState::default(), &mut front),
        (NOW, &*send),
    )?;
    assert!(!timed_out.load(Ordering::SeqCst), "the cycle waited for the writer");
    assert_eq!(*held(&batches), 1);
    assert_eq!(held(&acks).len(), AGENTS);
    assert!(held(&acks).iter().all(|(_, action)| *action == AckAction::Ack));
    let queued = report.tally.get("cmdb_queued").copied().unwrap_or(0);
    let full = report.tally.get("cmdb_queue_full").copied().unwrap_or(0);
    assert_eq!(queued + full, u64::try_from(AGENTS)?);
    assert!(full >= 1);
    assert_eq!(report.tally.get("cmdb_field_refused_host.name").copied(), Some(queued + full));
    assert!(report.rows > 0);
    drop(release);
    drop(front);
    handle.join().map_err(|_| "the writer thread panicked")?;
    Ok(())
}


#[test]
fn a_windows_metrics_line_queues_a_workstation_through_the_cycle() -> TestResult {
    let kinds: Arc<Mutex<Vec<(String, AssetKind)>>> = Arc::default();
    let log = Arc::clone(&kinds);
    let write: Box<WriteFn> = Box::new(move |_, _, _, job| {
        held(&log).push((job.agent.clone(), job.observation.kind));
        Ok(WriteReport::default())
    });
    let cmdb = engine()?;
    let (mut front, handle) = start_writer(Arc::clone(&cmdb), write, Arc::new(|| 0), AGENTS)?;
    sync_front(&mut front, &core_config::reload::current_config(&cmdb));
    let lines = [WINDOWS_LINE, LINUX_LINE];
    let deliveries = lines.iter().zip(1..).map(|(line, index)| Delivery {
        payload: line.as_bytes().to_vec(),
        ..delivery(index)
    });
    let (mut wiring, _acks) = bus(deliveries.collect());
    let ingest = IngestSettings::default();
    let metrics = metrics_view(&ingest, &Limits::default());
    let (send, _batches) = recording();
    run_cycle(
        &mut wiring,
        (&ingest, &metrics),
        (&mut CardinalityState::default(), &mut front),
        (NOW, &*send),
    )?;
    drop(front);
    handle.join().map_err(|_| "the writer thread panicked")?;
    let expected = [("agent-1".to_owned(), AssetKind::Workstation), ("agent-2".to_owned(), AssetKind::Server)];
    assert_eq!(*held(&kinds), expected);
    Ok(())
}
