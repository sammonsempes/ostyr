use crate::types::TestResult;
use sys_windows::random::{fill_random, MAX_DRAW_BYTES};


const SAMPLE_BYTES: usize = 16;


const FILL: u8 = 7;


const ZERO: u8 = 0;


#[test]
fn two_draws_are_filled_and_differ() -> TestResult {
    let mut first = [ZERO; SAMPLE_BYTES];
    let mut second = [ZERO; SAMPLE_BYTES];
    fill_random(&mut first).map_err(|status| format!("draw failed {status:#x}"))?;
    fill_random(&mut second).map_err(|status| format!("draw failed {status:#x}"))?;
    assert_ne!(first, second);
    assert_ne!(first, [ZERO; SAMPLE_BYTES]);
    Ok(())
}


#[test]
fn an_empty_or_oversized_buffer_is_refused_untouched() -> TestResult {
    let mut empty: [u8; 0] = [];
    assert_eq!(fill_random(&mut empty), Err(0));
    let mut large = [FILL; MAX_DRAW_BYTES + 1];
    assert_eq!(fill_random(&mut large), Err(0));
    assert!(large.iter().all(|byte| *byte == FILL));
    Ok(())
}


#[test]
fn the_largest_buffer_is_filled() -> TestResult {
    let mut buffer = [ZERO; MAX_DRAW_BYTES];
    fill_random(&mut buffer).map_err(|status| format!("draw failed {status:#x}"))?;
    assert_ne!(buffer, [ZERO; MAX_DRAW_BYTES]);
    Ok(())
}
