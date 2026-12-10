#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::directory::PARENT_GRACE_SECONDS;
use ad_export::settings::MAX_DEADLINE_SECONDS;
use core_config::sops_run::SOPS_DEADLINE;
use std::fs;
use types::TestResult;


fn readme() -> Result<String, std::io::Error> {
    fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))
}


#[test]
fn the_documented_stop_bound_is_built_from_the_code_constants() -> TestResult {
    let sops = SOPS_DEADLINE.as_secs();
    let total = sops + MAX_DEADLINE_SECONDS + PARENT_GRACE_SECONDS;
    let bound = format!("`{sops} + {MAX_DEADLINE_SECONDS} + {PARENT_GRACE_SECONDS} = {total} s`");
    let text = readme()?;
    assert!(text.contains(&bound), "README lacks: {bound}");
    assert!(text.contains(&format!("`TimeoutStopSec=` at or above {total} s")));
    assert!(text.contains(&format!("`stop_grace_period` at or above {total} s")));
    Ok(())
}


#[test]
fn the_readme_tells_the_deployer_the_supervisor_settings_and_the_prerequisites() -> TestResult {
    let text = readme()?;
    [
        "`KillMode=mixed`",
        "`KillMode=control-group` is wrong",
        "`init: true`",
        "/usr/bin/prlimit",
        "/usr/bin/sops",
        "/var/empty",
        "/proc/self/status",
        "one outbound TCP connection",
        "the settings file is refused at start",
        "a terminal ctrl-c",
        "SIGHUP",
        "Start-only, refused and audited `denied`",
        "applies after the current wait",
        "Accepted by design",
        "/dev/urandom",
    ]
    .iter()
    .try_for_each(|phrase| -> TestResult {
        assert!(text.to_lowercase().contains(&phrase.to_lowercase()), "README lacks: {phrase}");
        Ok(())
    })
}
