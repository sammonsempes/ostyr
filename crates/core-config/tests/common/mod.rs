#[cfg(target_os = "linux")]
pub mod gate;
pub mod reload;
pub mod types;
pub mod wait;


use std::path::PathBuf;


pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name)
}
