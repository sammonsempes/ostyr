use agent_command::action::valid_release_version;
use agent_windows::dispatch::AGENT_WINDOWS_VERSION;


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
    let healthy = tokio::sync::Notify::new();
    let executors = agent_windows::serve::session_executors([&route; agent_windows::serve::SESSION_CALLS], &restart, &healthy);
    assert_eq!(executors.version, AGENT_WINDOWS_VERSION);
    assert!(
        executors.kill.is_some()
            && executors.isolate.is_some()
            && executors.change_policy.is_some()
            && executors.update.is_some()
            && executors.desktop.is_some()
            && executors.deploy.is_some()
            && executors.restart.is_some()
    );
    Ok(())
}
