use detection::model::Detector;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error + Send + Sync>>;


/// What happens during one cycle.
pub type Act = Box<dyn Fn(&Detector) -> TestResult + Send + Sync>;


/// The second the clock shows when the cycle ends, and what happened during it.
pub type Step = (u64, Act);
