use crate::ranges::*;
use crate::types::TestResult;
use sys_windows::isolation_types::{IsolationError, PortRange, PortRangeFault};
use sys_windows::port_range::*;
use sys_windows::types::{BoundedError, SettingRow};


const FIRST_START: u32 = DYNAMIC_START;


const FIRST_COUNT: u32 = DYNAMIC_COUNT;


const TIMEOUT_MILLIS: u64 = 10_000;


const UNKNOWN_TAG: u16 = 8;


const NEGATIVE_BITS: u32 = 0xFFFF_FFFF;


fn fault_of<Value>(result: Result<Value, IsolationError>) -> Option<PortRangeFault> {
    match result {
        Err(IsolationError::PortRange(fault)) => Some(fault),
        _other => None,
    }
}


fn row(start: u32, count: u32) -> SettingRow {
    (Some(start), Some(count))
}


#[test]
fn the_range_grammar_matches_netsh() -> TestResult {
    assert_eq!(
        validate_range(MIN_RANGE_START, MIN_RANGE_COUNT)?,
        PortRange {
            low: FIRST_LOW,
            high: FIRST_HIGH
        }
    );
    assert_eq!(validate_range(FIRST_START, FIRST_COUNT)?, V4_RANGE);
    assert_eq!(fault_of(validate_range(MIN_RANGE_START - 1, FIRST_COUNT)), Some(PortRangeFault::Invalid));
    assert_eq!(fault_of(validate_range(FIRST_START, MIN_RANGE_COUNT - 1)), Some(PortRangeFault::Invalid));
    assert_eq!(fault_of(validate_range(FIRST_START, FIRST_COUNT + 1)), Some(PortRangeFault::Invalid));
    assert_eq!(fault_of(validate_range(PORT_LIMIT, MIN_RANGE_COUNT)), Some(PortRangeFault::Invalid));
    assert_eq!(fault_of(validate_range(u32::MAX, u32::MAX)), Some(PortRangeFault::Invalid));
    assert_eq!(fault_of(validate_range(0, 0)), Some(PortRangeFault::Invalid));
    Ok(())
}


#[test]
fn rows_that_agree_give_the_range_and_the_rest_are_refused() -> TestResult {
    let agreeing = [(None, None), row(FIRST_START, FIRST_COUNT), row(FIRST_START, FIRST_COUNT)];
    assert_eq!(agreed_range(&agreeing)?, V4_RANGE);
    let differing = [row(FIRST_START, FIRST_COUNT), row(OTHER_START, OTHER_COUNT)];
    assert_eq!(fault_of(agreed_range(&differing)), Some(PortRangeFault::Disagree));
    assert_eq!(fault_of(agreed_range(&[(None, None)])), Some(PortRangeFault::NoRows));
    assert_eq!(fault_of(agreed_range(&[])), Some(PortRangeFault::NoRows));
    assert_eq!(fault_of(agreed_range(&[(Some(FIRST_START), None)])), Some(PortRangeFault::Unreadable));
    assert_eq!(fault_of(agreed_range(&[(None, Some(FIRST_COUNT))])), Some(PortRangeFault::Unreadable));
    assert_eq!(fault_of(agreed_range(&[row(1, 1)])), Some(PortRangeFault::Invalid));
    Ok(())
}


#[test]
fn more_rows_than_a_machine_has_are_refused() -> TestResult {
    let at_the_cap = vec![row(FIRST_START, FIRST_COUNT); MAX_SETTING_ROWS];
    assert!(agreed_range(&at_the_cap).is_ok());
    let over = vec![row(FIRST_START, FIRST_COUNT); MAX_SETTING_ROWS + 1];
    assert_eq!(fault_of(agreed_range(&over)), Some(PortRangeFault::Unreadable));
    Ok(())
}


#[test]
fn one_range_serves_both_families() -> TestResult {
    let ranges = ranges_from_rows(&[row(OTHER_START, OTHER_COUNT)])?;
    assert_eq!(ranges.v4, V6_RANGE);
    assert_eq!(ranges.v6, ranges.v4);
    assert_eq!(fault_of(ranges_from_rows(&[])), Some(PortRangeFault::NoRows));
    Ok(())
}


#[test]
fn a_variant_is_a_number_nothing_or_unreadable() -> TestResult {
    assert_eq!(variant_number(VARIANT_I4, FIRST_START)?, Some(FIRST_START));
    assert_eq!(variant_number(VARIANT_UI4, FIRST_COUNT)?, Some(FIRST_COUNT));
    assert_eq!(variant_number(VARIANT_NULL, FIRST_START)?, None);
    assert_eq!(variant_number(VARIANT_EMPTY, FIRST_START)?, None);
    assert_eq!(fault_of(variant_number(UNKNOWN_TAG, FIRST_START)), Some(PortRangeFault::Unreadable));
    assert_eq!(
        fault_of(validate_range(variant_number(VARIANT_I4, NEGATIVE_BITS)?.unwrap_or(0), FIRST_COUNT)),
        Some(PortRangeFault::Invalid)
    );
    Ok(())
}


#[test]
fn a_bounded_failure_is_a_named_fault() -> TestResult {
    assert_eq!(
        fault_of::<()>(Err(bounded_fault(BoundedError::Timeout { millis: TIMEOUT_MILLIS }))),
        Some(PortRangeFault::Timeout)
    );
    assert_eq!(
        fault_of::<()>(Err(bounded_fault(BoundedError::WorkerFailed))),
        Some(PortRangeFault::Unreadable)
    );
    Ok(())
}
