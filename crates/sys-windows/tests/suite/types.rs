use std::error::Error;
use sys_windows::types::{Sha256Digest, SignerChain};


pub type ConfigChange = Box<dyn Fn(&mut sys_windows::types::ConfigReadback)>;


pub type WireChange = Box<dyn Fn(&mut sys_windows::isolation_wire::WireFilter)>;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Der = Vec<u8>;


#[cfg(windows)]
pub type Outcomes = Vec<Result<usize, sys_windows::types::SysmonReadError>>;


pub type Pinned = Sha256Digest;


pub type TestFailure = Box<dyn Error>;


pub type GoodPair = Result<(Der, Der, Pinned), TestFailure>;


pub type OptionalChain = Result<(Option<SignerChain>, Pinned), TestFailure>;


pub const V4_OCTETS: usize = 4;


pub type Octets = [u8; V4_OCTETS];
