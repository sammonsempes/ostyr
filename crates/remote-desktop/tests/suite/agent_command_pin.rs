use crate::common::types::TestResult;
use agent_command::model::{DESKTOP_SESSION_ID_HEX, MAX_DESKTOP_SECONDS};
use remote_desktop::gate_model::MAX_SESSION_SECONDS;
use remote_desktop::model::SESSION_ID_LENGTH;


const HEX_PER_BYTE: usize = 2;


#[test]
fn the_signed_desktop_ceilings_match_the_gate() -> TestResult {
    assert_eq!(u64::from(MAX_DESKTOP_SECONDS), MAX_SESSION_SECONDS);
    assert_eq!(DESKTOP_SESSION_ID_HEX, HEX_PER_BYTE * SESSION_ID_LENGTH);
    Ok(())
}
