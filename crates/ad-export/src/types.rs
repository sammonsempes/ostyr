use crate::request::Request;
use core_config::error::ConfigError;


pub type CheckResult = Result<(), ConfigError>;


pub type SerializeFn = fn(&Request) -> serde_json::Result<Vec<u8>>;
