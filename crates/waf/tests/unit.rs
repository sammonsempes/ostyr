use std::error::Error;
use std::fs;
use waf::limits::{MAX_DEADLINE_SECONDS, RENDER_BOUND_SECONDS};


const STEPS_PER_DELIVERY: u64 = 3;


const DELIVERIES_AT_A_STOP: u64 = 2;


fn setting(unit: &str, key: &str) -> Option<String> {
    unit.lines()
        .find_map(|line| line.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')).map(str::to_owned))
}


#[test]
fn the_unit_stops_with_mixed_kill_and_a_timeout_above_two_deliveries_each_with_its_render_bound() -> Result<(), Box<dyn Error>> {
    let unit = fs::read_to_string(format!("{}/packaging/ostyr-waf.service", env!("CARGO_MANIFEST_DIR")))?;
    assert_eq!(setting(&unit, "KillMode").as_deref(), Some("mixed"));
    let timeout: u64 = setting(&unit, "TimeoutStopSec").ok_or("no TimeoutStopSec")?.parse()?;
    assert!(timeout > DELIVERIES_AT_A_STOP * (RENDER_BOUND_SECONDS + STEPS_PER_DELIVERY * MAX_DEADLINE_SECONDS));
    assert_eq!(setting(&unit, "KillModeX"), None);
    Ok(())
}
