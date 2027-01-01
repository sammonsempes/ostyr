pub type TestError = Box<dyn std::error::Error>;


pub type TestResult = Result<(), TestError>;


pub type StoredAsset = (String, String, i64);


pub type Recorded = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;
