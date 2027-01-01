pub type TestError = Box<dyn std::error::Error>;


pub type TestResult = Result<(), TestError>;


pub type Calls = std::sync::Arc<std::sync::Mutex<Vec<String>>>;


pub type CellMutation = (&'static str, fn(&mut sla_report::model::ReportLine));
