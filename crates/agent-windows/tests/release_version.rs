use agent_windows::dispatch::AGENT_WINDOWS_VERSION;


const PART_COUNT: usize = 3;


const MAX_PART: u64 = 999_999_999;


pub fn valid_release_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == PART_COUNT
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (*part == "0" || !part.starts_with('0'))
                && part.parse::<u64>().is_ok_and(|number| number <= MAX_PART)
        })
}


#[test]
fn the_compiled_version_is_a_release_version() -> Result<(), Box<dyn std::error::Error>> {
    assert!(valid_release_version(AGENT_WINDOWS_VERSION), "{AGENT_WINDOWS_VERSION}");
    Ok(())
}


#[test]
fn the_grammar_refuses_a_leading_zero_and_a_ten_digit_part() -> Result<(), Box<dyn std::error::Error>> {
    [
        "01.0.0",
        "0.00.1",
        "1234567890.0.0",
        "1.2",
        "1.2.3.4",
        "1.2.x",
        "",
        "1..2",
        "+1.0.0",
        "-1.0.0",
    ]
    .iter()
    .for_each(|text| assert!(!valid_release_version(text), "{text}"));
    ["0.0.0", "0.1.0", "999999999.999999999.999999999"]
        .iter()
        .for_each(|text| assert!(valid_release_version(text), "{text}"));
    Ok(())
}


#[test]
fn the_session_executors_carry_the_compiled_version_and_every_route() -> Result<(), Box<dyn std::error::Error>> {
    let route = |_command: agent_command::model::Command| Ok(());
    let restart = tokio::sync::Notify::new();
    let executors = agent_windows::serve::session_executors([&route, &route, &route, &route, &route, &route], &restart);
    assert_eq!(executors.version, AGENT_WINDOWS_VERSION);
    assert!(
        executors.kill.is_some()
            && executors.isolate.is_some()
            && executors.change_policy.is_some()
            && executors.update.is_some()
            && executors.restart.is_some()
    );
    Ok(())
}
