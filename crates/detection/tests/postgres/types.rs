use detection::error::DetectionError;
use siem_ingest::model::LoopReport;
use std::sync::Arc;


pub type Shape = (usize, i32, Vec<Vec<Vec<u8>>>);


pub type Handler = Arc<dyn Fn(&str) -> crate::fake::Reply + Send + Sync>;


/// What the loop returned, and its lines cycle by cycle.
pub type LoopEnd = (Result<LoopReport, DetectionError>, Vec<Vec<String>>);
