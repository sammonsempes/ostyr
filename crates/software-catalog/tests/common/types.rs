pub type TestResult = Result<(), Box<dyn std::error::Error>>;


pub type Outcome = fn(&str) -> Result<software_catalog::api_model::PlanView, software_catalog::read_error::ReadError>;


pub type Case = (Outcome, axum::http::StatusCode, &'static str);


pub type RemovalPlan = Vec<(software_catalog::model::ActionKind, Vec<String>)>;
