#[path = "support/types.rs"]
mod types;


use oncall::alert::{Event, LifecycleState, Phase};
use oncall::lifecycle::transition;
use oncall::rows::phase_name;
use types::TestResult;
use web_ui::api::{ONCALL_ACKNOWLEDGE_STATES, ONCALL_RESOLVE_STATES, ONCALL_STATES};


const PHASES: [Phase; 4] = [Phase::Open, Phase::Acknowledged, Phase::Escalated, Phase::Resolved];


fn accepting(event: Event) -> Vec<&'static str> {
    PHASES
        .iter()
        .filter(|phase| transition(LifecycleState { phase: **phase, level: 0 }, event).is_ok())
        .map(|phase| phase_name(*phase))
        .collect()
}


#[test]
fn the_action_state_lists_are_what_the_real_lifecycle_accepts() -> TestResult {
    assert_eq!(accepting(Event::Acknowledge), ONCALL_ACKNOWLEDGE_STATES);
    assert_eq!(accepting(Event::Resolve), ONCALL_RESOLVE_STATES);
    assert_eq!(PHASES.map(phase_name), ONCALL_STATES);
    Ok(())
}
