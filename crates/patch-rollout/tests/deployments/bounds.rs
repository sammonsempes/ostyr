use crate::common::{deployment_of, entry, file_of, refusal, wave_of, with, EXAMPLE};
use crate::types::TestResult;
use agent_command::deploy::MAX_SETTLE_SECONDS;
use patch_rollout::deploy_file::parse_deployments;
use patch_rollout::limits::{
    MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_DEPLOYMENT_FILE_BYTES, MAX_SOAK_SECONDS, MAX_STOP_AFTER_FAILURES, MAX_WAVES, MAX_WAVE_DEVICES,
};


const FILE_BYTES: usize = 65_536;


const DEPLOYMENTS: usize = 64;


const WAVES: usize = 8;


const WAVE_DEVICES: usize = 256;


const DEPLOYMENT_DEVICES: usize = 1_024;


const FAILURES: usize = 16;


const SOAK_SECONDS: u32 = 604_800;


const SMALL_FLOOD: usize = 2_000;


const TWO: usize = 2;


const TEN_MEGABYTES: usize = 10_485_760;


const DEVICE_FLOOD: usize = 100_000;


const NESTING: usize = 100;


const NESTING_FLOOD: usize = 30_000;


const FULL_WAVES: usize = 4;


fn deployments(count: usize) -> String {
    let entries: Vec<String> = (0..count).map(|index| deployment_of(&format!("d{index}"), &[wave_of("a", 1)])).collect();
    file_of(&entries)
}


fn waves(count: usize) -> Vec<String> {
    (0..count).map(|index| wave_of(&format!("w{index}-"), 1)).collect()
}


fn padded(length: usize) -> String {
    format!("{EXAMPLE}{}", "\n".repeat(length.saturating_sub(EXAMPLE.len())))
}


#[test]
fn the_production_limits_are_the_ones_of_the_call() -> TestResult {
    assert_eq!(
        [
            MAX_DEPLOYMENT_FILE_BYTES,
            MAX_DEPLOYMENTS,
            MAX_WAVES,
            MAX_WAVE_DEVICES,
            MAX_DEPLOYMENT_DEVICES,
            MAX_STOP_AFTER_FAILURES
        ],
        [FILE_BYTES, DEPLOYMENTS, WAVES, WAVE_DEVICES, DEPLOYMENT_DEVICES, FAILURES]
    );
    assert_eq!(MAX_SOAK_SECONDS, SOAK_SECONDS);
    Ok(())
}


#[test]
fn a_file_of_the_maximum_size_loads_and_one_byte_more_is_refused() -> TestResult {
    assert_eq!(padded(FILE_BYTES).len(), FILE_BYTES);
    assert!(parse_deployments(padded(FILE_BYTES).as_bytes()).is_ok());
    assert!(refusal(&padded(FILE_BYTES + 1))?.ends_with("too_large"));
    assert!(refusal(&padded(TEN_MEGABYTES))?.ends_with("too_large"));
    Ok(())
}


#[test]
fn sixty_four_deployments_load_and_one_more_is_refused() -> TestResult {
    assert_eq!(parse_deployments(deployments(DEPLOYMENTS).as_bytes())?.deployments.len(), DEPLOYMENTS);
    assert!(refusal(&deployments(DEPLOYMENTS + 1))?.ends_with("too_many_deployments"));
    Ok(())
}


#[test]
fn eight_waves_per_deployment_load_and_one_more_is_refused() -> TestResult {
    let full = file_of(&[deployment_of("a", &waves(WAVES)), deployment_of("b", &waves(WAVES))]);
    assert_eq!(entry(&parse_deployments(full.as_bytes())?, 1)?.waves.len(), WAVES);
    assert!(refusal(&file_of(&[deployment_of("a", &waves(WAVES + 1))]))?.ends_with("too_many_waves"));
    Ok(())
}


#[test]
fn a_wave_of_256_devices_loads_and_one_more_is_refused() -> TestResult {
    let full = file_of(&[deployment_of("a", &[wave_of("x", WAVE_DEVICES), wave_of("y", WAVE_DEVICES)])]);
    assert!(parse_deployments(full.as_bytes()).is_ok());
    let over = file_of(&[deployment_of("a", &[wave_of("x", 1), wave_of("y", WAVE_DEVICES + 1)])]);
    assert!(refusal(&over)?.ends_with("too_many_wave_devices"));
    Ok(())
}


#[test]
fn a_deployment_of_1024_devices_loads_and_one_more_is_refused() -> TestResult {
    let full: Vec<String> = (0..FULL_WAVES).map(|index| wave_of(&format!("w{index}-"), WAVE_DEVICES)).collect();
    let two = file_of(&[deployment_of("a", &full), deployment_of("b", &[wave_of("x", WAVE_DEVICES)])]);
    assert_eq!(parse_deployments(two.as_bytes())?.deployments.len(), TWO);
    let over: Vec<String> = full.into_iter().chain([wave_of("z", 1)]).collect();
    assert!(refusal(&file_of(&[deployment_of("a", &over)]))?.ends_with("too_many_devices"));
    Ok(())
}


#[test]
fn a_flood_of_devices_is_refused_by_size_and_a_smaller_one_by_count() -> TestResult {
    assert!(refusal(&file_of(&[deployment_of("a", &[wave_of("d", DEVICE_FLOOD)])]))?.ends_with("too_large"));
    assert!(refusal(&file_of(&[deployment_of("a", &[wave_of("d", SMALL_FLOOD)])]))?.ends_with("too_many_wave_devices"));
    Ok(())
}


#[test]
fn deep_nesting_is_refused_before_the_typed_pass() -> TestResult {
    let nested = |depth: usize| format!("tenant: acme\ndeployments:\n  {}x\n", "- ".repeat(depth));
    assert!(refusal(&nested(NESTING))?.ends_with("too_deep"));
    assert!(parse_deployments(nested(NESTING_FLOOD).as_bytes()).is_err());
    assert!(refusal(&with("          - PC01", "          - - PC01")?)?.ends_with("too_deep"));
    Ok(())
}


#[test]
fn the_numbers_stop_at_their_bounds() -> TestResult {
    let soak = |value: u32| with("soak_seconds: 3600", &format!("soak_seconds: {value}"));
    assert!(parse_deployments(soak(SOAK_SECONDS)?.as_bytes()).is_ok());
    assert!(refusal(&soak(SOAK_SECONDS + 1)?)?.ends_with("deployments[0]: waves[0]: soak_seconds_over"));
    let stop = |value: usize| with("stop_after_failures: 1", &format!("stop_after_failures: {value}"));
    assert_eq!(entry(&parse_deployments(stop(FAILURES)?.as_bytes())?, 0)?.stop_after_failures, FAILURES);
    assert!(refusal(&stop(FAILURES + 1)?)?.ends_with("deployments[0]: stop_after_failures_over"));
    let settle = |value: u32| with("settle_seconds: 30", &format!("settle_seconds: {value}"));
    assert!(parse_deployments(settle(MAX_SETTLE_SECONDS)?.as_bytes()).is_ok());
    assert!(refusal(&settle(MAX_SETTLE_SECONDS + 1)?)?.ends_with("deployments[0]: the deploy settle time is invalid"));
    Ok(())
}


#[test]
fn a_number_below_zero_or_not_a_number_is_refused() -> TestResult {
    for value in ["-1", "~", "null", "x", "1.5", "99999999999999999999999"] {
        assert!(
            refusal(&with("settle_seconds: 30", &format!("settle_seconds: {value}"))?)?.contains("settle_seconds: "),
            "{value}"
        );
        assert!(
            refusal(&with("stop_after_failures: 1", &format!("stop_after_failures: {value}"))?)?.contains("stop_after_failures: "),
            "{value}"
        );
        assert!(
            refusal(&with("soak_seconds: 3600", &format!("soak_seconds: {value}"))?)?.contains("soak_seconds: "),
            "{value}"
        );
    }
    Ok(())
}


#[test]
fn the_first_pass_that_refuses_names_the_reason() -> TestResult {
    let crowded = |entry: &str| format!("tenant: acme\ndeployments:\n{}", format!("  - {entry}\n").repeat(DEPLOYMENTS + 1));
    let not_text: Vec<u8> = vec![u8::MAX; FILE_BYTES + 1];
    let shown = parse_deployments(&not_text).err().ok_or("accepted")?.to_string();
    assert!(shown.ends_with("too_large"));
    assert!(refusal("\t%")?.contains("only printable ASCII"));
    assert!(refusal("tenant: !x acme%")?.contains("percent signs"));
    assert!(refusal(&format!("{}  - !x a\n", crowded("a")))?.contains("tags are not allowed"));
    assert!(refusal(&crowded("groups: all"))?.ends_with("too_many_deployments"));
    Ok(())
}
