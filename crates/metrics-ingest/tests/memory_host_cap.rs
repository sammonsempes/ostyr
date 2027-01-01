#[path = "common/peak.rs"]
mod peak;


use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::host::host_rows;
use metrics_ingest::model::{HostCaller, Limits, Outcome};
use peak::{high_water_kib, report, reset_high_water};


const MACHINES: usize = 100;


const EVENTS: usize = 3;


const LIST: usize = 64;


const NAME_LETTERS: usize = 60;


const LETTER: &str = "\u{10400}";


const BUDGET_KIB: u64 = 102_400;


const STAMP: u64 = 1_700_000_000_000_000_000;


fn event(machine: usize, round: usize) -> String {
    let long = LETTER.repeat(NAME_LETTERS);
    let entries: Vec<String> = (0..LIST)
        .map(|index| format!(r#"{{"mountpoint":"/{long}{machine}-{round}-{index}","value":1}}"#))
        .collect();
    let list = entries.join(",");
    format!(r#"{{"event":{{"dataset":"ostyr.host_metrics"}},"metrics":{{"system.filesystem.limit":[{list}],"system.filesystem.free":[{list}]}}}}"#)
}


fn convert(state: &mut CardinalityState, machine: usize, round: usize) -> Outcome {
    let agent = format!("agent-{machine}");
    let caller = HostCaller {
        tenant: "a",
        agent_id: &agent,
        received_nanos: STAMP,
    };
    let limits = Limits {
        max_values_per_label: MACHINES * LIST * EVENTS,
        ..Limits::default()
    };
    host_rows(event(machine, round).as_bytes(), &caller, &limits, state)
}


#[test]
fn a_hundred_machines_at_their_cap_stay_under_the_byte_cap_of_the_tenant() -> Result<(), Box<dyn std::error::Error>> {
    let mut state = CardinalityState::default();
    reset_high_water()?;
    let before = high_water_kib()?;
    let rows: usize = (0..MACHINES)
        .flat_map(|machine| (0..EVENTS).map(move |round| (machine, round)))
        .map(|(machine, round)| convert(&mut state, machine, round).rows.len())
        .sum();
    let growth = high_water_kib()?.saturating_sub(before);
    let entry = state.tenants.get("a").ok_or("no tenant")?;
    let cap = Limits::default();
    let (bytes, names) = (entry.bytes, entry.hosts.values().map(|host| host.mounts.len()).sum::<usize>());
    report(&format!(
        "{MACHINES} machines: {names} names, {rows} rows, state {bytes} bytes, growth {growth} KiB"
    ))?;
    assert_eq!((entry.hosts.len(), names), (MACHINES, MACHINES * cap.max_mounts_per_host));
    assert!(bytes < cap.max_state_bytes_per_tenant, "{bytes}");
    assert!(growth < BUDGET_KIB, "{growth} KiB");
    Ok(())
}
