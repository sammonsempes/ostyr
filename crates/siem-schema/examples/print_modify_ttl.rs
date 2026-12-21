use siem_schema::compose::{EVENTS_DAYS, EVENTS_TABLE};
use siem_schema::migrate::render_modify_ttl;
use siem_schema::ttl::TtlSettings;
use std::io::Write;


fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = TtlSettings {
        default_days: EVENTS_DAYS,
        default_move_after_days: None,
        tiers: Vec::new(),
        storage_policy: None,
        cold_volume: None,
    };
    write!(std::io::stdout(), "{}", render_modify_ttl(EVENTS_TABLE, &settings)?)?;
    Ok(())
}
