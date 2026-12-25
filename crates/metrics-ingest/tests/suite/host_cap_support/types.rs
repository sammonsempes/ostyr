use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::consume::ConsumeReport;
use metrics_ingest::model::Limits;
use serde_json::Value;


pub struct Bench {
    pub state: CardinalityState,
    pub limits: Limits,
    pub now: u64,
    pub failing: bool,
}


impl Default for Bench {
    fn default() -> Self {
        Self {
            state: CardinalityState::default(),
            limits: Limits::default(),
            now: crate::host_cap::NOW,
            failing: false,
        }
    }
}


pub type Rows = Vec<Value>;


pub type Fed = Result<(ConsumeReport, Rows), Box<dyn std::error::Error>>;
