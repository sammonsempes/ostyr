#[path = "params.rs"]
pub mod params;


use hunt_packs::model::{Baseline, Cost, HuntPack, Source};
use metric_alerts::fetch::FetchSettings;
pub use params::param;


pub const NOW: u64 = 1_700_000_000;


pub const WINDOW: u64 = 86_400;


pub const ROWS: u64 = 1_000;


pub const SECONDS: u64 = 10;


pub const BYTES: u64 = 1_000_000;


pub const TIMEOUT_MS: u64 = 10_000;


pub const PASSWORD: &str = "HUNTPW-7d1e";


pub const QUERY: &str =
    "SELECT 1 FROM events WHERE tenant = {tenant:String} AND ts BETWEEN {window_start:DateTime64(3)} AND {window_end:DateTime64(3)};";


pub fn pack() -> HuntPack {
    HuntPack {
        id: "sample".to_string(),
        title: "Sample".to_string(),
        hypothesis: "A sample".to_string(),
        technique: "T1059".to_string(),
        source: Source::Clickhouse,
        query: QUERY.to_string(),
        schedule_seconds: WINDOW,
        window_seconds: WINDOW,
        cost: Cost {
            max_rows: ROWS,
            max_seconds: SECONDS,
            max_bytes_read: Some(BYTES),
        },
        baseline: Baseline { max_matches: 0 },
        tests: Vec::new(),
    }
}


pub fn settings(port: u16) -> FetchSettings {
    FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_string(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: TIMEOUT_MS,
        database: None,
    }
}
