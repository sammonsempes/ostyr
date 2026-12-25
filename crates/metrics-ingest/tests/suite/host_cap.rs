use crate::common::types::TestResult;
use crate::consume::{delivery, held, make_bus, recording_sender, tally};
use crate::host_cap_types::{Bench, Fed, Rows};
use metrics_ingest::agent_writer::idle_front;
use metrics_ingest::cardinality::{admit_series, series_cost, text_cost, CardinalityState, TenantCardinality};
use metrics_ingest::consume::run_cycle;
use metrics_ingest::consumer_settings::metrics_view;
use metrics_ingest::decode::{row_bytes, Series};
use metrics_ingest::host::host_rows;
use metrics_ingest::model::{DropReason, HostCaller, HostMount, Limits, MetricKind, Outcome, Refusal, SampleRow, DEFAULT_MAX_MOUNTS_PER_HOST};
use metrics_ingest::types::LabelMap;
use serde_json::Value;
use siem_ingest::model::{AckAction, Delivery};
use siem_ingest::settings::IngestSettings;
use std::collections::BTreeSet;
use std::ops::Range;


pub const NOW: u64 = 1_790_230_470_084_404_000;


pub const CAP: usize = 128;


const LIST: usize = 64;


const BOTH_LISTS: u64 = 2;


const FLOOD: usize = 157;


const FETCH: usize = 20;


const SHARED: usize = 100;


const REST: usize = 28;


const FIVE: usize = 5;


const HEALTHY_EVENTS: usize = 3;


const TIGHT_VALUES: usize = 200;


const TIGHT_REST: usize = 72;


const NEW_NAMES: usize = 200;


const HOST_SCALARS: [&str; 3] = ["system.cpu.utilization", "system.memory.available", "system.uptime"];


const LONG_NAME: usize = 4_096;


const LIMIT: &str = "system.filesystem.limit";


const FREE: &str = "system.filesystem.free";


const REFUSED: &str = "ostyr.agent.metrics_refused";


const REPEATS: usize = 4;


const ROW_BUDGET: usize = 40_000;


pub fn names(range: Range<usize>) -> Vec<String> {
    range.map(|index| format!("/m{index}")).collect()
}


fn list(paths: &[String]) -> String {
    let entries: Vec<String> = paths
        .iter()
        .map(|path| format!(r#"{{"mountpoint":{},"value":1}}"#, Value::from(path.as_str())))
        .collect();
    entries.join(",")
}


pub fn event(limit: &[String], free: &[String]) -> String {
    format!(
        r#"{{"event":{{"dataset":"ostyr.host_metrics"}},"host":{{"id":"claimed"}},"metrics":{{"system.cpu.utilization":0.5,"system.memory.available":7,"system.uptime":10,"{LIMIT}":[{}],"{FREE}":[{}]}}}}"#,
        list(limit),
        list(free)
    )
}


pub fn sent(tenant: &str, agent: &str, payload: &str) -> Delivery {
    delivery(&format!("events.{tenant}"), payload, 1, &[&format!("{tenant}:{agent}:1:0")])
}


fn both(tenant: &str, agent: &str, range: Range<usize>) -> Vec<Delivery> {
    names(range).chunks(LIST).map(|chunk| sent(tenant, agent, &event(chunk, chunk))).collect()
}


pub fn feed(bench: &mut Bench, deliveries: Vec<Delivery>) -> Fed {
    let ingest = IngestSettings::default();
    let metrics = metrics_view(&ingest, &bench.limits);
    let (mut wiring, bus) = make_bus(deliveries, (None, false));
    let (send, bodies) = recording_sender(bench.failing);
    let report = run_cycle(
        &mut wiring,
        (&ingest, &metrics),
        (&mut bench.state, &mut idle_front()),
        (bench.now, &*send),
    )?;
    assert!(held(&bus.acks).iter().all(|(_, action)| *action == AckAction::Ack));
    let text = held(&bodies).concat();
    let rows = text.lines().map(serde_json::from_str).collect::<Result<Rows, _>>()?;
    Ok((report, rows))
}


fn field<'a>(row: &'a Value, label: &str) -> &'a str {
    row.get("labels")
        .and_then(|labels| labels.get(label))
        .and_then(Value::as_str)
        .unwrap_or("")
}


fn of<'a>(rows: &'a [Value], metric: &str, agent: &str) -> Vec<&'a Value> {
    rows.iter()
        .filter(|row| row.get("metric").and_then(Value::as_str) == Some(metric) && field(row, "host.id") == agent)
        .collect()
}


fn mounts(rows: &[Value], metric: &str, agent: &str) -> BTreeSet<String> {
    of(rows, metric, agent).iter().map(|row| field(row, "mountpoint").to_owned()).collect()
}


fn gauge(rows: &[Value], agent: &str) -> Vec<String> {
    of(rows, REFUSED, agent)
        .iter()
        .filter_map(|row| row.get("value"))
        .map(Value::to_string)
        .collect()
}


fn tenant_of<'a>(state: &'a CardinalityState, tenant: &str) -> Result<&'a TenantCardinality, String> {
    state.tenants.get(tenant).ok_or_else(|| format!("no tenant {tenant}"))
}


fn recount(tenant: &TenantCardinality) -> usize {
    let series: usize = tenant
        .series
        .iter()
        .map(|(name, labels)| text_cost(name) + labels.iter().map(|(key, value)| text_cost(key) + text_cost(value)).sum::<usize>())
        .sum();
    let values: usize = tenant
        .values
        .iter()
        .map(|(key, seen)| text_cost(key) + seen.iter().map(|value| text_cost(value)).sum::<usize>())
        .sum();
    let hosts: usize = tenant
        .hosts
        .iter()
        .map(|(agent, host)| text_cost(agent) + host.mounts.iter().map(|name| text_cost(name)).sum::<usize>())
        .sum();
    series + values + hosts
}


#[test]
fn a_flood_of_one_machine_leaves_the_disk_of_a_new_one_stored() -> TestResult {
    let mut bench = Bench::default();
    let known = (0..FLOOD)
        .step_by(FETCH)
        .map(|first| {
            let last = FLOOD.min(first + FETCH);
            feed(&mut bench, both("a", "bad", first * LIST..last * LIST)).map(|(_, rows)| mounts(&rows, LIMIT, "bad"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let stored: BTreeSet<String> = known.into_iter().flatten().collect();
    let (_, after) = feed(&mut bench, vec![sent("a", "new", &event(&["/".to_owned()], &["/".to_owned()]))])?;
    assert_eq!(mounts(&after, LIMIT, "new"), BTreeSet::from(["/".to_owned()]));
    assert_eq!(stored, names(0..CAP).into_iter().collect());
    assert_eq!(mounts(&after, FREE, "new"), BTreeSet::from(["/".to_owned()]));
    Ok(())
}


#[test]
fn the_cap_of_the_machine_is_read_before_the_caps_of_the_tenant() -> TestResult {
    let mut bench = Bench::default();
    bench.limits.max_values_per_label = TIGHT_VALUES;
    feed(&mut bench, both("a", "full", 0..CAP))?;
    feed(&mut bench, both("a", "half", CAP..CAP + TIGHT_REST))?;
    let extra = event(&["/extra".to_owned()], &[]);
    let (own, _) = feed(&mut bench, vec![sent("a", "full", &extra)])?;
    assert_eq!(own.dropped.get(&DropReason::HostValueCap), Some(&1));
    assert_eq!(own.dropped.get(&DropReason::LabelValueCap), None);
    let (shared, _) = feed(&mut bench, vec![sent("a", "half", &extra)])?;
    assert_eq!(shared.dropped.get(&DropReason::HostValueCap), None);
    assert_eq!(shared.dropped.get(&DropReason::LabelValueCap), Some(&1));
    Ok(())
}


#[test]
fn a_full_machine_keeps_its_known_disks_and_every_measure_without_a_mount() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "full", 0..CAP))?;
    let (report, rows) = feed(&mut bench, both("a", "full", 0..CAP + LIST))?;
    assert_eq!(mounts(&rows, LIMIT, "full"), names(0..CAP).into_iter().collect());
    assert_eq!(mounts(&rows, FREE, "full"), names(0..CAP).into_iter().collect());
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), Some(&u64::try_from(LIST + LIST)?));
    HOST_SCALARS
        .iter()
        .for_each(|metric| assert_eq!(of(&rows, metric, "full").len(), HEALTHY_EVENTS, "{metric}"));
    Ok(())
}


#[test]
fn a_measure_without_a_mount_new_to_a_full_machine_is_stored() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "full", 0..CAP))?;
    let late = r#"{"event":{"dataset":"ostyr.host_metrics"},"metrics":{"system.oom_kills":1}}"#;
    let (_, rows) = feed(&mut bench, vec![sent("a", "full", late)])?;
    assert_eq!(of(&rows, "system.oom_kills", "full").len(), 1);
    Ok(())
}


#[test]
fn the_cap_takes_128_names_and_refuses_the_next() -> TestResult {
    assert_eq!(DEFAULT_MAX_MOUNTS_PER_HOST, CAP);
    let mut bench = Bench::default();
    let (at, rows) = feed(&mut bench, both("a", "m", 0..CAP))?;
    assert_eq!((at.dropped.get(&DropReason::HostValueCap), mounts(&rows, LIMIT, "m").len()), (None, CAP));
    let (over, after) = feed(&mut bench, both("a", "m", CAP..CAP + 1))?;
    assert_eq!(over.dropped.get(&DropReason::HostValueCap), Some(&BOTH_LISTS));
    assert!(mounts(&after, LIMIT, "m").is_empty());
    Ok(())
}


#[test]
fn two_machines_with_the_same_names_have_each_their_own_count() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "one", 0..SHARED))?;
    feed(&mut bench, both("a", "two", 0..SHARED))?;
    feed(&mut bench, both("a", "one", SHARED..SHARED + REST))?;
    let (report, rows) = feed(&mut bench, both("a", "two", CAP..CAP + REST))?;
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), None);
    assert_eq!(mounts(&rows, LIMIT, "two").len(), REST);
    let hosts = &tenant_of(&bench.state, "a")?.hosts;
    let counts: Vec<(&str, usize)> = hosts.iter().map(|(agent, host)| (agent.as_str(), host.mounts.len())).collect();
    assert_eq!(counts, vec![("one", CAP), ("two", CAP)]);
    Ok(())
}


#[test]
fn a_name_the_tenant_knows_counts_for_a_machine_that_is_new_to_it() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "one", 0..CAP))?;
    feed(&mut bench, both("a", "two", CAP..CAP + CAP))?;
    let (report, _) = feed(&mut bench, vec![sent("a", "two", &event(&names(0..1), &[]))])?;
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), Some(&1));
    Ok(())
}


#[test]
fn the_machine_of_the_certificate_is_counted_not_the_one_the_payload_claims() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "real", 0..CAP + FIVE))?;
    let hosts: Vec<&String> = tenant_of(&bench.state, "a")?.hosts.keys().collect();
    assert_eq!(hosts, vec!["real"]);
    let (claimed, rows) = feed(&mut bench, both("a", "claimed", 0..1))?;
    assert_eq!(claimed.dropped.get(&DropReason::HostValueCap), None);
    assert_eq!(gauge(&rows, "claimed"), vec!["0.0"]);
    Ok(())
}


#[test]
fn the_same_agent_id_in_two_tenants_is_two_machines() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "pc", 0..CAP))?;
    let (report, rows) = feed(&mut bench, both("b", "pc", CAP..CAP + CAP))?;
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), None);
    assert_eq!(mounts(&rows, LIMIT, "pc").len(), CAP);
    Ok(())
}


#[test]
fn the_gauge_counts_each_refused_name_once_and_goes_back_to_zero_at_every_later_event() -> TestResult {
    let mut bench = Bench::default();
    let (_, first) = feed(&mut bench, both("a", "full", 0..CAP))?;
    assert_eq!(gauge(&first, "full"), vec!["0.0"; CAP / LIST]);
    let mut batch = both("a", "full", CAP..CAP + FIVE);
    batch.extend(both("a", "calm", 0..1));
    let (report, rows) = feed(&mut bench, batch)?;
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), Some(&u64::try_from(FIVE + FIVE)?));
    assert_eq!(gauge(&rows, "full"), vec!["5.0"]);
    assert_eq!(gauge(&rows, "calm"), vec!["0.0"]);
    assert!(of(&rows, REFUSED, "full")
        .iter()
        .all(|row| row.get("unit").and_then(Value::as_str) == Some("{mount}")));
    let (_, again) = feed(&mut bench, both("a", "full", CAP..CAP + 1))?;
    assert_eq!(gauge(&again, "full"), vec!["1.0"]);
    (0..HEALTHY_EVENTS).try_for_each(|_| -> TestResult {
        let (_, after) = feed(&mut bench, both("a", "full", 0..1))?;
        assert_eq!(gauge(&after, "full"), vec!["0.0"]);
        Ok(())
    })
}


#[test]
fn the_gauge_counts_the_names_of_the_free_list_alone() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "full", 0..CAP))?;
    let (report, rows) = feed(&mut bench, vec![sent("a", "full", &event(&[], &names(CAP..CAP + FIVE)))])?;
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), Some(&u64::try_from(FIVE)?));
    assert_eq!(gauge(&rows, "full"), vec!["5.0"]);
    Ok(())
}


#[test]
fn the_gauge_is_stored_as_a_gauge_that_is_not_monotonic() -> TestResult {
    let mut bench = Bench::default();
    let (_, rows) = feed(&mut bench, both("a", "pc", 0..1))?;
    let kinds: Vec<Option<&str>> = of(&rows, REFUSED, "pc")
        .iter()
        .map(|row| row.get("kind").and_then(Value::as_str))
        .collect();
    assert_eq!(kinds, vec![Some("gauge")]);
    let (outcome, _) = converted(&Limits::default());
    let built: Vec<(MetricKind, bool)> = outcome
        .rows
        .iter()
        .filter(|row| row.name == REFUSED)
        .map(|row| (row.kind, row.monotonic))
        .collect();
    assert_eq!(built, vec![(MetricKind::Gauge, false)]);
    Ok(())
}


#[test]
fn a_full_machine_is_told_of_the_text_of_a_name_before_its_cap() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "full", 0..CAP))?;
    let (report, rows) = feed(&mut bench, vec![sent("a", "full", &event(&["/\u{1b}[31m".to_owned()], &[]))])?;
    assert_eq!(report.dropped.get(&DropReason::ControlCharacter), Some(&1));
    assert_eq!(report.dropped.get(&DropReason::HostValueCap), None);
    assert_eq!(gauge(&rows, "full"), vec!["1.0"]);
    Ok(())
}


fn converted(limits: &Limits) -> (Outcome, CardinalityState) {
    let mut state = CardinalityState::default();
    let caller = HostCaller {
        tenant: "a",
        agent_id: "pc",
        received_nanos: NOW,
    };
    let payload = event(&["/data".to_owned()], &[]);
    let outcome = host_rows(payload.as_bytes(), &caller, limits, &mut state);
    (outcome, state)
}


fn owned_bytes(row: &SampleRow) -> usize {
    let series = Series {
        name: &row.name,
        unit: &row.unit,
        kind: row.kind,
        monotonic: row.monotonic,
        resource: &Ok(LabelMap::new()),
    };
    row_bytes(&row.tenant, &series, &row.labels, &row.buckets)
}


#[test]
fn the_row_budget_counts_the_mount_name_to_the_byte() -> TestResult {
    let (free, state) = converted(&Limits::default());
    let exact = free.rows.iter().map(owned_bytes).sum::<usize>() + recount(tenant_of(&state, "a")?);
    let within = |bytes: usize| {
        let limits = Limits {
            max_row_bytes_total: bytes,
            ..Limits::default()
        };
        converted(&limits).0
    };
    let taken = within(exact);
    assert_eq!((taken.refusal, taken.rows.len()), (None, free.rows.len()));
    let refused = within(exact - 1);
    assert_eq!(
        (refused.refusal, refused.rows.len()),
        (Some(Refusal::TooManyRowBytes { bytes: exact }), 0)
    );
    Ok(())
}


#[test]
fn a_zero_lost_with_its_insert_comes_back_with_the_redelivery() -> TestResult {
    let mut bench = Bench::default();
    feed(&mut bench, both("a", "full", 0..CAP + FIVE))?;
    bench.failing = true;
    assert!(feed(&mut bench, both("a", "full", 0..1)).is_err());
    bench.failing = false;
    let (_, rows) = feed(&mut bench, both("a", "full", 0..1))?;
    assert_eq!(gauge(&rows, "full"), vec!["0.0"]);
    Ok(())
}


#[test]
fn a_name_the_text_rules_or_the_tenant_refuse_is_in_the_gauge_too() -> TestResult {
    let mut bench = Bench::default();
    let hostile = ["/ok".to_owned(), "x".repeat(LONG_NAME), "/\u{1b}[31m".to_owned(), "/\u{202e}x".to_owned()];
    let (text, rows) = feed(&mut bench, vec![sent("a", "odd", &event(&hostile, &hostile))])?;
    assert_eq!(text.dropped.get(&DropReason::TextTooLong), Some(&BOTH_LISTS));
    assert_eq!(gauge(&rows, "odd"), vec!["3.0"]);
    assert_eq!(tenant_of(&bench.state, "a")?.hosts.get("odd").map(|host| host.mounts.len()), Some(1));
    bench.limits.max_values_per_label = 1;
    let (_, full) = feed(&mut bench, vec![sent("a", "odd", &event(&["/new".to_owned()], &[]))])?;
    assert_eq!(gauge(&full, "odd"), vec!["1.0"]);
    Ok(())
}


#[test]
fn names_that_differ_by_case_alone_are_different_names() -> TestResult {
    let mut bench = Bench::default();
    let cased: Vec<String> = (0..LIST)
        .map(|index| (0..LIST).map(|place| if place == index { 'A' } else { 'a' }).collect())
        .collect();
    let (_, rows) = feed(&mut bench, vec![sent("a", "case", &event(&cased, &cased))])?;
    assert_eq!(mounts(&rows, LIMIT, "case").len(), LIST);
    assert_eq!(gauge(&rows, "case"), vec!["0.0"]);
    Ok(())
}


#[test]
fn a_machine_the_full_tenant_refuses_leaves_nothing_in_the_state() -> TestResult {
    let mut bench = Bench::default();
    bench.limits.max_values_per_label = 1;
    feed(&mut bench, both("a", "first", 0..1))?;
    let before = tenant_of(&bench.state, "a")?.bytes;
    let (report, rows) = feed(&mut bench, both("a", "late", 1..NEW_NAMES + 1))?;
    assert_eq!(tally(&report, "no_rows"), u64::try_from(REPEATS)?);
    assert!(rows.is_empty());
    feed(&mut bench, both("a", "first", 1..NEW_NAMES + 1))?;
    let after = tenant_of(&bench.state, "a")?;
    assert_eq!((after.bytes, recount(after)), (before, before));
    assert_eq!(after.hosts.keys().collect::<Vec<_>>(), vec!["first"]);
    assert_eq!(after.hosts.get("first").map(|host| host.mounts.len()), Some(1));
    Ok(())
}


#[test]
fn a_flood_that_ends_in_a_refusal_for_size_leaves_a_state_that_adds_up() -> TestResult {
    let mut bench = Bench::default();
    bench.limits.max_row_bytes_total = ROW_BUDGET;
    let (report, rows) = feed(&mut bench, both("a", "big", 0..LIST))?;
    assert_eq!((tally(&report, "refused"), rows.len()), (1, 0));
    let entry = tenant_of(&bench.state, "a")?;
    assert_eq!(entry.bytes, recount(entry));
    let series_names = entry.series.iter().filter(|(name, _)| name == LIMIT).count();
    assert_eq!(entry.hosts.get("big").map(|host| host.mounts.len()), Some(series_names));
    assert!(series_names > 0 && series_names < LIST, "{series_names}");
    Ok(())
}


#[test]
fn the_byte_cap_counts_the_sets_of_the_machines() -> TestResult {
    let labels = vec![("host.id".to_owned(), "pc".to_owned()), ("mountpoint".to_owned(), "/a".to_owned())];
    let mount = HostMount { agent_id: "pc", name: "/a" };
    let key = (LIMIT.to_owned(), labels.clone());
    let bare = series_cost(&TenantCardinality::default(), &key, None);
    let whole = bare + text_cost("pc") + text_cost("/a");
    let admit = |bytes: usize| {
        let mut state = CardinalityState::default();
        let limits = Limits {
            max_state_bytes_per_tenant: bytes,
            ..Limits::default()
        };
        let answer = admit_series(&mut state, "a", (LIMIT, &labels), Some(&mount), &limits);
        (answer, state)
    };
    let (refused, empty) = admit(whole - 1);
    assert_eq!(refused, Err(DropReason::StateBytesCap));
    assert_eq!((tenant_of(&empty, "a")?.bytes, tenant_of(&empty, "a")?.hosts.len()), (0, 0));
    let (taken, mut state) = admit(whole);
    assert_eq!((taken, tenant_of(&state, "a")?.bytes), (Ok(()), whole));
    let more = [("/a", FREE), ("/b", LIMIT), ("/b", FREE)];
    more.iter()
        .try_for_each(|(name, metric)| {
            let next = vec![("host.id".to_owned(), "pc".to_owned()), ("mountpoint".to_owned(), (*name).to_owned())];
            admit_series(
                &mut state,
                "a",
                (metric, &next),
                Some(&HostMount { agent_id: "pc", name }),
                &Limits::default(),
            )
        })
        .map_err(|reason| reason.to_string())?;
    let entry = tenant_of(&state, "a")?;
    assert_eq!(entry.bytes, recount(entry));
    Ok(())
}
