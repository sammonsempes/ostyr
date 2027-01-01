use crate::common::types::TestResult;
use crate::consume::{held, make_bus, recording_sender, tally, Capture, ANCHOR};
use crate::host_cap::{event, feed, names, sent, CAP, NOW};
use crate::host_cap_types::Bench;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::heartbeat::beat_if_reached;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use metrics_ingest::agent_writer::idle_front;
use metrics_ingest::cardinality::{due_tenant_caps, host_warn_due, warn_due, CardinalityState, WARN_INTERVAL_NANOS};
use metrics_ingest::consume::{run_loop, Hooks};
use metrics_ingest::consumer_settings::{metrics_view, open_consumer};
use metrics_ingest::heartbeat::{real_now, Beating};
use metrics_ingest::model::{DropReason, HostCaller, Limits};
use metrics_ingest::receive::receive_export;
use metrics_ingest::types::Dropped;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::metrics::v1::{metric::Data, Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics};
use prost::Message;
use siem_ingest::settings::IngestSettings;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::tempdir;


const EVENTS: usize = 1_000;


const LIST: usize = 64;


const MACHINE_LINE: &str = "machine at its cap of mount names";


const TENANT_LINE: &str = "tenant metrics cap reached";


const PAIR: usize = 2;


const LIVE_CYCLES: u64 = 3;


const UP_CAP: usize = 192;


const SMALL_ROW_BUDGET: usize = 20_000;


fn logged<Answer>(work: impl FnOnce() -> Answer) -> Result<(Answer, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let answer = tracing::subscriber::with_default(subscriber, work);
    let text = String::from_utf8(held(&bytes).clone())?;
    Ok((answer, text))
}


fn marked(index: usize) -> String {
    event(&[format!("/secret-mount-{index}")], &[])
}


fn fill(bench: &mut Bench, agent: &str) -> TestResult {
    let all = names(0..CAP);
    let events = all.chunks(LIST).map(|chunk| sent("a", agent, &event(chunk, chunk))).collect();
    feed(bench, events).map(drop)
}


#[test]
fn a_machine_at_its_cap_is_told_once_an_hour_by_its_agent_id() -> TestResult {
    let mut bench = Bench::default();
    fill(&mut bench, "pc-one")?;
    fill(&mut bench, "pc-two")?;
    let flood = |agent: &str| (0..EVENTS).map(|index| sent("a", agent, &marked(index))).collect::<Vec<_>>();
    let (first, text) = logged(|| feed(&mut bench, flood("pc-one")))?;
    assert_eq!(first?.0.fetched, EVENTS);
    assert_eq!(text.matches(MACHINE_LINE).count(), 1, "{text}");
    assert!(text.contains(r#"tenant="a" host="pc-one" cap=128"#), "{text}");
    assert!(!text.contains("secret-mount"), "{text}");
    let (_, other) = logged(|| feed(&mut bench, flood("pc-two")).map(drop))?;
    assert_eq!((other.matches(MACHINE_LINE).count(), other.matches("pc-two").count()), (1, 1), "{other}");
    bench.now = NOW + WARN_INTERVAL_NANOS - 1;
    let (_, early) = logged(|| feed(&mut bench, vec![sent("a", "pc-one", &marked(0))]).map(drop))?;
    assert!(!early.contains(MACHINE_LINE), "{early}");
    bench.now = NOW + WARN_INTERVAL_NANOS;
    let (_, late) = logged(|| feed(&mut bench, vec![sent("a", "pc-one", &marked(0))]).map(drop))?;
    assert_eq!(late.matches(MACHINE_LINE).count(), 1, "{late}");
    let (_, calm) = logged(|| feed(&mut bench, vec![sent("a", "pc-two", &event(&names(0..1), &[]))]).map(drop))?;
    assert!(!calm.contains(MACHINE_LINE), "{calm}");
    Ok(())
}


#[test]
fn a_full_tenant_is_told_once_an_hour_for_each_label() -> TestResult {
    let mut bench = Bench::default();
    bench.limits.max_values_per_label = 1;
    feed(&mut bench, vec![sent("a", "first", &event(&names(0..1), &[]))])?;
    let again = |full: &mut Bench, agent: &str| logged(|| feed(full, vec![sent("a", agent, &marked(0)), sent("a", agent, &marked(1))]).map(drop));
    let (_, mount) = again(&mut bench, "first")?;
    assert_eq!(mount.matches(TENANT_LINE).count(), 1, "{mount}");
    assert!(
        mount.contains(r#"tenant="a" cap="label_value_cap" label="mountpoint""#) && !mount.contains("secret-mount"),
        "{mount}"
    );
    let (_, host) = again(&mut bench, "second")?;
    assert_eq!(host.matches(TENANT_LINE).count(), 1, "{host}");
    assert!(host.contains(r#"label="host.id""#), "{host}");
    assert!(!again(&mut bench, "third")?.1.contains(TENANT_LINE));
    bench.now = NOW + WARN_INTERVAL_NANOS;
    assert_eq!(again(&mut bench, "third")?.1.matches(TENANT_LINE).count(), 1);
    bench.limits.max_series_per_tenant = 1;
    let (_, series) = again(&mut bench, "first")?;
    assert!(series.contains(r#"cap="series_cap" label="none""#), "{series}");
    Ok(())
}


#[test]
fn a_tenant_at_its_byte_cap_is_told_once_without_a_label() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, vec![sent("a", "pc", &event(&names(0..1), &[]))])?;
    bench.limits.max_state_bytes_per_tenant = bench.state.tenants.get("a").ok_or("no tenant a")?.bytes;
    let (answer, text) = logged(|| feed(&mut bench, vec![sent("a", "pc", &marked(0)), sent("a", "pc", &marked(1))]))?;
    assert_eq!(answer?.0.dropped.get(&DropReason::StateBytesCap), Some(&u64::try_from(PAIR)?));
    assert_eq!(text.matches(TENANT_LINE).count(), 1, "{text}");
    assert!(text.contains(r#"tenant="a" cap="state_bytes_cap" label="none""#), "{text}");
    Ok(())
}


#[test]
fn a_machine_whose_event_is_refused_for_its_size_is_told_all_the_same() -> TestResult {
    let mut bench = Bench::default();
    fill(&mut bench, "pc")?;
    bench.limits.max_row_bytes_total = SMALL_ROW_BUDGET;
    let payload = event(&["/secret-mount".to_owned()], &names(0..LIST));
    let (answer, text) = logged(|| feed(&mut bench, vec![sent("a", "pc", &payload)]))?;
    let (report, rows) = answer?;
    assert_eq!((tally(&report, "refused"), rows.len()), (1, 0));
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), Some(&1));
    assert_eq!(text.matches(MACHINE_LINE).count(), 1, "{text}");
    Ok(())
}


#[test]
fn the_line_of_a_machine_gives_the_cap_of_the_settings() -> TestResult {
    let mut bench = Bench::default();
    bench.limits.max_mounts_per_host = LIST;
    let (answer, text) = logged(|| fill(&mut bench, "pc"))?;
    answer?;
    assert_eq!(text.matches(MACHINE_LINE).count(), 1, "{text}");
    assert!(text.contains(r#"tenant="a" host="pc" cap=64"#), "{text}");
    Ok(())
}


#[test]
fn a_machine_and_its_tenant_at_their_caps_in_one_event_are_both_told() -> TestResult {
    let mut bench = Bench::default();
    fill(&mut bench, "pc")?;
    bench.limits.max_series_per_tenant = 1;
    let payload = event(&["/secret-mount".to_owned()], &[]).replace(r#""system.uptime""#, r#""system.oom_kills":1,"system.uptime""#);
    let (answer, text) = logged(|| feed(&mut bench, vec![sent("a", "pc", &payload)]))?;
    let dropped = answer?.0.dropped;
    assert_eq!(dropped.get(&DropReason::SeriesCap), Some(&1));
    assert_eq!(dropped.get(&DropReason::HostValueCap), Some(&1));
    assert_eq!((text.matches(MACHINE_LINE).count(), text.matches(TENANT_LINE).count()), (1, 1), "{text}");
    Ok(())
}


#[test]
fn a_warning_is_due_at_first_and_after_an_hour_either_way() -> TestResult {
    assert!(warn_due(None, 0));
    assert!(!warn_due(Some(NOW), NOW));
    assert!(!warn_due(Some(NOW), NOW - WARN_INTERVAL_NANOS + 1));
    assert!(warn_due(Some(NOW), NOW - WARN_INTERVAL_NANOS));
    assert!(warn_due(Some(NOW), NOW + WARN_INTERVAL_NANOS));
    Ok(())
}


#[test]
fn an_unknown_tenant_or_machine_has_nothing_to_tell() -> TestResult {
    let mut state = CardinalityState::default();
    let caller = HostCaller {
        tenant: "a",
        agent_id: "pc",
        received_nanos: NOW,
    };
    let dropped = Dropped::from([(DropReason::SeriesCap, 1)]);
    assert!(!host_warn_due(&mut state, "a", "pc", NOW));
    assert!(due_tenant_caps(&mut state, "a", &dropped, None, NOW).is_empty());
    assert_eq!(metrics_ingest::host::capped_label(&state, &caller, &Limits::default()), "mountpoint");
    assert!(state.tenants.is_empty());
    Ok(())
}


fn otlp(label: &str, value: &str) -> Vec<u8> {
    let point = NumberDataPoint {
        time_unix_nano: NOW,
        value: Some(opentelemetry_proto::tonic::metrics::v1::number_data_point::Value::AsInt(1)),
        attributes: vec![metrics_ingest::host::string_pair(label, value)],
        ..NumberDataPoint::default()
    };
    let metric = Metric {
        name: "cpu".to_owned(),
        data: Some(Data::Gauge(Gauge { data_points: vec![point] })),
        ..Metric::default()
    };
    let scope = ScopeMetrics {
        metrics: vec![metric],
        ..ScopeMetrics::default()
    };
    let resource = ResourceMetrics {
        scope_metrics: vec![scope],
        ..ResourceMetrics::default()
    };
    ExportMetricsServiceRequest {
        resource_metrics: vec![resource],
    }
    .encode_to_vec()
}


#[test]
fn an_otlp_sender_at_a_tenant_cap_is_told_without_its_label() -> TestResult {
    let limits = Limits {
        max_values_per_label: 1,
        ..Limits::default()
    };
    let settings = metrics_view(&IngestSettings::default(), &limits);
    let state = Mutex::new(CardinalityState::default());
    let export = |name: &str| receive_export(&settings, &otlp("secret-label", name), "a", &state, NOW, &|| Duration::ZERO, &|| false);
    let (_, text) = logged(|| ["one", "two", "three"].map(export))?;
    assert_eq!(text.matches(TENANT_LINE).count(), 1, "{text}");
    assert!(text.contains(r#"tenant="a" cap="label_value_cap" label="none""#), "{text}");
    assert!(!text.contains("secret-label"), "{text}");
    Ok(())
}


#[test]
fn an_otlp_sender_at_the_label_key_cap_is_told_without_its_label() -> TestResult {
    let limits = Limits {
        max_label_keys_per_tenant: 1,
        ..Limits::default()
    };
    let settings = metrics_view(&IngestSettings::default(), &limits);
    let state = Mutex::new(CardinalityState::default());
    let export = |label: &str| receive_export(&settings, &otlp(label, "x"), "a", &state, NOW, &|| Duration::ZERO, &|| false);
    let (_, text) = logged(|| ["secret-one", "secret-two", "secret-three"].map(export))?;
    assert_eq!(text.matches(TENANT_LINE).count(), 1, "{text}");
    assert!(text.contains(r#"tenant="a" cap="label_key_cap" label="none""#), "{text}");
    assert!(!text.contains("secret-"), "{text}");
    Ok(())
}


#[test]
fn an_otlp_sender_that_stays_at_a_cap_is_told_again_after_an_hour() -> TestResult {
    let limits = Limits {
        max_values_per_label: 1,
        ..Limits::default()
    };
    let settings = metrics_view(&IngestSettings::default(), &limits);
    let state = Mutex::new(CardinalityState::default());
    let export = |now: u64| {
        let work = || ["one", "two"].map(|name| receive_export(&settings, &otlp("key", name), "a", &state, now, &|| Duration::ZERO, &|| false));
        logged(work).map(|(_, text)| text.matches(TENANT_LINE).count())
    };
    let told = [NOW, NOW + WARN_INTERVAL_NANOS - 1, NOW + WARN_INTERVAL_NANOS]
        .into_iter()
        .map(export)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(told, vec![1, 0, 1]);
    Ok(())
}


const LIVE: &str =
    "audit_file: /var/lib/metrics/audit.log\ningest:\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\nlimits:\n  max_mounts_per_host: ";


#[test]
fn the_cap_is_read_again_at_each_cycle_and_a_lower_one_forgets_nothing() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("metrics.yaml");
    fs::write(&path, format!("{LIVE}{CAP}\n"))?;
    let log = genesis_log(io::sink());
    let audit: Arc<SharedAuditFn> = Arc::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) });
    let engines = open_consumer(path.clone(), &audit)?;
    let limits = Arc::clone(&engines.limits);
    let (mut wiring, _) = make_bus(Vec::new(), (None, false));
    let round = AtomicU64::new(0);
    wiring.fetch = Box::new(move |_| {
        let next = [UP_CAP, LIST]
            .get(usize::from(round.fetch_add(1, Ordering::SeqCst) > 0))
            .copied()
            .unwrap_or(LIST);
        fs::write(&path, format!("{LIVE}{next}\n"))?;
        assert!(matches!(reload(&limits), ReloadOutcome::Applied { .. } | ReloadOutcome::Unchanged));
        let all = names(0..UP_CAP + LIST);
        Ok(all.chunks(LIST).map(|chunk| sent("a", "pc", &event(chunk, &[]))).collect())
    });
    let (send, bodies) = recording_sender(false);
    let beating = Beating {
        path: None,
        now: &real_now,
        touch: beat_if_reached,
    };
    let hooks = Hooks {
        now: &|| NOW,
        sleep: &|_| (),
        send: &*send,
        beating: &beating,
        max_cycles: LIVE_CYCLES,
    };
    let mut state = CardinalityState::default();
    run_loop(&mut wiring, &engines, (&mut state, &mut idle_front()), (&hooks, &|| false));
    let stored: Vec<usize> = held(&bodies).iter().map(|body| body.matches("system.filesystem.limit").count()).collect();
    assert_eq!(stored, vec![CAP, UP_CAP, UP_CAP]);
    assert_eq!(CAP / LIST, PAIR);
    Ok(())
}
