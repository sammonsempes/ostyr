use crate::common::types::{Failure, TestResult};
use crate::pool_support::{set_mode, OPEN};
use crate::pooled::rig;
use crate::support::{long_deadline, params, python_fixture, run_base, token_secret};
use connector_manifest::error::ConnectorError;
use connector_manifest::pooled::run_pooled;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};


const BASE_OFFSET: u32 = 600;


fn base_uid() -> u32 {
    run_base(BASE_OFFSET)
}


const FOUR_UIDS: u32 = 4;


const EXIT_THREE_CODE: i32 = 3;


const MARKER: &str = "log-secret-marker-3377";


const STDERR_AND_FAIL: &str = r#"
import json, sys
request = json.loads(sys.stdin.readline())
sys.stderr.write("echo " + request["secrets"]["token-file"] + "\n")
sys.stderr.flush()
sys.exit(3)
"#;


const ECHO_REPLY: &str = r#"
import json, sys
request = json.loads(sys.stdin.readline())
print(json.dumps({"status": "error", "error": "failed"}))
"#;


const FAILING_FIND: &str = "#!/bin/sh\nexit 3\n";


static CAPTURE: LazyLock<Result<PathBuf, String>> = LazyLock::new(start_capture);


fn start_capture() -> Result<PathBuf, String> {
    let (file, path) = tempfile::NamedTempFile::new()
        .map_err(|error| error.to_string())?
        .keep()
        .map_err(|error| error.to_string())?;
    tracing_log::LogTracer::init().map_err(|error| error.to_string())?;
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(Arc::new(file))
        .finish();
    tracing::subscriber::set_global_default(subscriber).map_err(|error| error.to_string())?;
    Ok(path)
}


/// Forced by every pool test before it runs: the log macros then run their format arguments, so no log line depends on test scheduling.
pub fn ensure_capture() -> Result<&'static PathBuf, Failure> {
    CAPTURE.as_ref().map_err(|error| error.clone().into())
}


#[test]
fn a_secret_reaches_no_log_line_and_no_error_on_any_path() -> TestResult {
    let path = ensure_capture()?;
    let mut rig = rig(base_uid(), FOUR_UIDS)?;
    let package = python_fixture(STDERR_AND_FAIL)?;
    let value = params("{}")?;
    let secrets = vec![token_secret(MARKER)];
    let mut spec = crate::pool_support::pooled_spec(&package, &rig.parent.path, long_deadline(), &value);
    spec.secrets = &secrets;
    let failed = run_pooled(&spec, &rig.host, &rig.pool).err().ok_or("the run succeeded")?;
    assert!(matches!(failed, ConnectorError::RunFailed { code: Some(EXIT_THREE_CODE) }), "{failed:?}");
    assert!(!format!("{failed} {failed:?}").contains(MARKER));
    let scripts = tempfile::tempdir()?;
    set_mode(scripts.path(), OPEN)?;
    fs::write(scripts.path().join("find"), FAILING_FIND)?;
    set_mode(&scripts.path().join("find"), OPEN)?;
    rig.host.find = scripts.path().join("find");
    let replying = python_fixture(ECHO_REPLY)?;
    let mut second = crate::pool_support::pooled_spec(&replying, &rig.parent.path, long_deadline(), &value);
    second.secrets = &secrets;
    let outcome = run_pooled(&second, &rig.host, &rig.pool)?;
    assert!(outcome.cleanup_failed && !format!("{outcome:?}").contains(MARKER));
    let captured = fs::read_to_string(path)?;
    assert!(captured.contains("is quarantined"), "the capture works: {captured}");
    assert!(!captured.contains(MARKER), "a secret reached a log line");
    Ok(())
}
