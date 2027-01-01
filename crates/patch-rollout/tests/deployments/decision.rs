use crate::common::{entry, EXAMPLE};
use crate::types::TestResult;
use agent_command::deploy::DEPLOY_FAILURE_WORDS;
use patch_rollout::deploy::{failure_reason, halt_word, next_devices, INTERRUPTED, PROTECTED_PACKAGE_LOST, ROLLBACK_FAILED};
use patch_rollout::deploy_file::parse_deployments;
use patch_rollout::error::RunError;
use patch_rollout::types::{Decision, Deployment, DeviceRun, DeviceStatus, FailureReason, HaltReason};
use std::error::Error;
use time::{Duration, OffsetDateTime};


const NOW: OffsetDateTime = time::macros::datetime!(2026-12-23 12:00 UTC);


const LAST_TIME: OffsetDateTime = time::macros::datetime!(9999-12-31 23:59:59 UTC);


const SOAK_SECONDS: u32 = 3_600;


const DEVICE_COUNT: usize = 5;


const PILOTS: usize = 2;


const HALT_WORDS: usize = 3;


const TWO_TOLERATED: usize = 2;


const MOST_TOLERATED: usize = 16;


const SOAK: Duration = Duration::seconds(SOAK_SECONDS as i64);


const DEVICES: [&str; DEVICE_COUNT] = ["pilot-1", "pilot-2", "srv-1", "srv-2", "srv-3"];


const ISSUED: DeviceStatus = DeviceStatus::Issued { sequence: 7, issued_at: NOW };


const DONE: DeviceStatus = DeviceStatus::Succeeded {
    at: time::macros::datetime!(2026-12-23 10:00 UTC),
};


const FRESH: DeviceStatus = DeviceStatus::NotIssued;


fn failed(word: &str) -> DeviceStatus {
    DeviceStatus::Failed {
        reason: failure_reason(word),
    }
}


/// The first deployment of the example: two pilots, a soak of one hour, three servers, one failure tolerated.
fn deployment(stop_after_failures: usize) -> Result<Deployment, Box<dyn Error>> {
    let file = parse_deployments(EXAMPLE.as_bytes())?;
    Ok(Deployment {
        stop_after_failures,
        ..entry(&file, 0)?.clone()
    })
}


fn runs(statuses: [DeviceStatus; DEVICE_COUNT]) -> Vec<DeviceRun> {
    DEVICES
        .iter()
        .zip(statuses)
        .map(|(device, status)| DeviceRun {
            tenant: "acme".to_owned(),
            device: (*device).to_owned(),
            status,
        })
        .collect()
}


fn decide(stop_after_failures: usize, statuses: [DeviceStatus; DEVICE_COUNT]) -> Result<Decision, Box<dyn Error>> {
    Ok(next_devices(&deployment(stop_after_failures)?, &runs(statuses), NOW)?)
}


fn issue(wave: usize, devices: &[&str]) -> Decision {
    Decision::Issue {
        wave,
        devices: devices.iter().map(|device| (*device).to_owned()).collect(),
    }
}


#[test]
fn a_new_run_lists_the_first_wave_only() -> TestResult {
    assert_eq!(decide(0, [FRESH; DEVICE_COUNT])?, issue(0, &["pilot-1", "pilot-2"]));
    Ok(())
}


#[test]
fn an_issued_device_is_never_listed_again() -> TestResult {
    assert_eq!(decide(0, [ISSUED, FRESH, FRESH, FRESH, FRESH])?, issue(0, &["pilot-2"]));
    assert_eq!(decide(0, [ISSUED, ISSUED, FRESH, FRESH, FRESH])?, Decision::Waiting { wave: 0 });
    assert_eq!(decide(0, [DONE, DONE, DONE, ISSUED, FRESH])?, issue(1, &["srv-3"]));
    Ok(())
}


#[test]
fn a_wave_opens_only_when_every_device_before_it_succeeded() -> TestResult {
    assert_eq!(decide(0, [DONE, ISSUED, FRESH, FRESH, FRESH])?, Decision::Waiting { wave: 0 });
    assert_eq!(decide(0, [ISSUED, DONE, FRESH, FRESH, FRESH])?, Decision::Waiting { wave: 0 });
    assert_eq!(decide(0, [DONE, DONE, FRESH, FRESH, FRESH])?, issue(1, &["srv-1", "srv-2", "srv-3"]));
    assert_eq!(decide(0, [DONE, DONE, DONE, DONE, ISSUED])?, Decision::Waiting { wave: 1 });
    assert_eq!(decide(0, [DONE; DEVICE_COUNT])?, Decision::Complete);
    Ok(())
}


#[test]
fn the_soak_runs_from_the_last_success_and_its_boundary_counts_as_elapsed() -> TestResult {
    let long_ago = DeviceStatus::Succeeded { at: NOW - SOAK - SOAK };
    let at = |time: OffsetDateTime| DeviceStatus::Succeeded { at: time };
    let opened = issue(1, &["srv-1", "srv-2", "srv-3"]);
    assert_eq!(decide(0, [at(NOW - SOAK), long_ago, FRESH, FRESH, FRESH])?, opened);
    let short = NOW - SOAK + Duration::SECOND;
    let held = Decision::Soaking {
        wave: 0,
        until: NOW + Duration::SECOND,
    };
    assert_eq!(decide(0, [at(short), long_ago, FRESH, FRESH, FRESH])?, held);
    assert_eq!(decide(0, [long_ago, at(short), FRESH, FRESH, FRESH])?, held);
    Ok(())
}


#[test]
fn the_last_wave_soaks_before_the_deployment_is_complete() -> TestResult {
    let mut rollout = deployment(0)?;
    rollout.waves.iter_mut().for_each(|wave| wave.soak_seconds = SOAK_SECONDS);
    let last = |at: OffsetDateTime| runs([DONE, DONE, DONE, DONE, DeviceStatus::Succeeded { at }]);
    assert_eq!(next_devices(&rollout, &last(NOW), NOW)?, Decision::Soaking { wave: 1, until: NOW + SOAK });
    assert_eq!(next_devices(&rollout, &last(NOW - SOAK), NOW)?, Decision::Complete);
    Ok(())
}


#[test]
fn a_success_dated_in_the_future_holds_the_next_wave() -> TestResult {
    let ahead = DeviceStatus::Succeeded { at: NOW + SOAK };
    assert_eq!(
        decide(0, [ahead, DONE, FRESH, FRESH, FRESH])?,
        Decision::Soaking {
            wave: 0,
            until: NOW + SOAK + SOAK
        }
    );
    let last = DeviceStatus::Succeeded { at: LAST_TIME };
    assert!(matches!(decide(0, [last, DONE, FRESH, FRESH, FRESH])?, Decision::Soaking { wave: 0, .. }));
    Ok(())
}


#[test]
fn failures_equal_to_the_threshold_go_on_and_one_more_stops() -> TestResult {
    let stopped = |wave: usize| Decision::Stopped {
        wave,
        reason: HaltReason::TooManyFailures,
    };
    let bad = failed("install_failed");
    assert_eq!(decide(0, [bad, FRESH, FRESH, FRESH, FRESH])?, stopped(0));
    assert_eq!(decide(1, [bad, FRESH, FRESH, FRESH, FRESH])?, issue(0, &["pilot-2"]));
    assert_eq!(decide(1, [bad, bad, FRESH, FRESH, FRESH])?, stopped(0));
    assert_eq!(decide(TWO_TOLERATED, [bad, bad, bad, FRESH, FRESH])?, stopped(1));
    assert_eq!(decide(1, [DONE, DONE, bad, bad, FRESH])?, stopped(1));
    assert_eq!(decide(1, [DONE, DONE, bad, FRESH, ISSUED])?, issue(1, &["srv-2"]));
    Ok(())
}


#[test]
fn a_tolerated_failure_still_holds_the_next_wave() -> TestResult {
    let bad = failed("busy");
    assert_eq!(decide(1, [bad, DONE, FRESH, FRESH, FRESH])?, Decision::Waiting { wave: 0 });
    assert_eq!(decide(1, [DONE, DONE, DONE, DONE, bad])?, Decision::Waiting { wave: 1 });
    Ok(())
}


#[test]
fn a_failure_that_leaves_the_machine_broken_stops_at_once_whatever_the_threshold() -> TestResult {
    let cases = [
        (ROLLBACK_FAILED, HaltReason::RollbackFailed),
        (INTERRUPTED, HaltReason::Interrupted),
        (PROTECTED_PACKAGE_LOST, HaltReason::ProtectedPackageLost),
    ];
    for (word, reason) in cases {
        assert!(DEPLOY_FAILURE_WORDS.contains(&word));
        assert_eq!(halt_word(reason), word);
        assert_eq!(
            decide(MOST_TOLERATED, [DONE, failed(word), FRESH, FRESH, FRESH])?,
            Decision::Stopped { wave: 0, reason }
        );
        assert_eq!(
            decide(0, [failed("busy"), DONE, failed(word), FRESH, FRESH])?,
            Decision::Stopped { wave: 1, reason }
        );
    }
    assert_eq!(halt_word(HaltReason::TooManyFailures), "too_many_failures");
    Ok(())
}


#[test]
fn a_lost_protected_package_is_read_and_stops_while_other_machines_still_run() -> TestResult {
    assert_eq!(PROTECTED_PACKAGE_LOST, "protected_package_lost");
    assert_eq!(failure_reason("protected_package_lost"), FailureReason::ProtectedPackageLost);
    let lost = failed("protected_package_lost");
    let stopped = |wave: usize| Decision::Stopped {
        wave,
        reason: HaltReason::ProtectedPackageLost,
    };
    assert_eq!(decide(1, [lost, ISSUED, FRESH, FRESH, FRESH])?, stopped(0));
    assert_eq!(decide(MOST_TOLERATED, [DONE, DONE, ISSUED, lost, FRESH])?, stopped(1));
    assert_eq!(decide(MOST_TOLERATED, [DONE, DONE, ISSUED, ISSUED, lost])?, stopped(1));
    assert_eq!(decide(MOST_TOLERATED, [failed("busy"), DONE, ISSUED, lost, FRESH])?, stopped(1));
    Ok(())
}


#[test]
fn every_other_failure_word_is_a_plain_failure() -> TestResult {
    let plain = DEPLOY_FAILURE_WORDS
        .iter()
        .filter(|word| failure_reason(word) == FailureReason::Other)
        .count();
    assert_eq!(plain + HALT_WORDS, DEPLOY_FAILURE_WORDS.len());
    assert_eq!(failure_reason("rolled_back"), FailureReason::Other);
    assert_eq!(failure_reason("no_such_word"), FailureReason::Other);
    Ok(())
}


#[test]
fn a_stop_wins_over_devices_still_to_issue_and_over_a_finished_wave() -> TestResult {
    let stopped = decide(0, [failed("busy"), FRESH, FRESH, FRESH, FRESH])?;
    assert!(matches!(stopped, Decision::Stopped { wave: 0, .. }));
    let last = decide(0, [DONE, DONE, DONE, DONE, failed("busy")])?;
    assert!(matches!(last, Decision::Stopped { wave: 1, .. }));
    Ok(())
}


#[test]
fn runs_that_do_not_match_the_deployment_decide_nothing() -> TestResult {
    let rollout = deployment(0)?;
    let good = runs([FRESH; DEVICE_COUNT]);
    let edited = |change: fn(&mut DeviceRun)| {
        let mut copy = good.clone();
        copy.iter_mut().take(1).for_each(change);
        next_devices(&rollout, &copy, NOW)
    };
    assert_eq!(edited(|run| run.tenant = "other".to_owned()), Err(RunError::TenantMismatch));
    assert_eq!(edited(|run| run.device = "PILOT-1".to_owned()), Err(RunError::UnknownDevice));
    assert_eq!(edited(|run| run.device = "pilot-2".to_owned()), Err(RunError::RepeatedDevice));
    let missing: Vec<DeviceRun> = good.iter().skip(1).cloned().collect();
    assert_eq!(next_devices(&rollout, &missing, NOW), Err(RunError::MissingDevice));
    assert_eq!(next_devices(&rollout, &[], NOW), Err(RunError::MissingDevice));
    let words = [
        RunError::TenantMismatch,
        RunError::UnknownDevice,
        RunError::RepeatedDevice,
        RunError::MissingDevice,
    ]
    .map(|error| error.to_string());
    assert_eq!(words, ["tenant_mismatch", "unknown_device", "repeated_device", "missing_device"]);
    Ok(())
}


#[test]
fn a_built_deployment_with_an_empty_wave_never_opens_the_next() -> TestResult {
    let mut rollout = deployment(0)?;
    rollout.waves.iter_mut().take(1).for_each(|wave| wave.devices.clear());
    let rest: Vec<DeviceRun> = runs([FRESH; DEVICE_COUNT]).into_iter().skip(PILOTS).collect();
    assert_eq!(next_devices(&rollout, &rest, NOW)?, Decision::Waiting { wave: 0 });
    Ok(())
}
