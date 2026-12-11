pub type TestError = Box<dyn std::error::Error>;


pub type TestResult = Result<(), TestError>;


#[cfg(unix)]
pub type StandHandle = std::thread::JoinHandle<std::io::Result<Vec<String>>>;


pub type Captured = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;


#[cfg(unix)]
pub type CostReadStub = fn(
    &cloud_cost::settings::CostLoadConfig,
    &str,
    &cloud_cost::read::DailyQuery,
    cloud_cost::read::ReadCaps,
) -> Result<Vec<cloud_cost::read::DailyCost>, cloud_cost::read::ReadError>;
