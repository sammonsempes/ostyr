#![cfg(unix)]


use crate::common::types::TestResult;
use crate::read_stub::{changed_reply, finish, lines_of, ok_reply, serve_script, TRACE_HEX};
use std::fs::write;
use std::net::TcpListener;
use traces_ingest::read_cli::{run_read_cli, ReadCliError, USAGE};


const NOW: u64 = 1_800_000_000;


const SECRET_MODE: u32 = 0o600;


const WEEK: &str = "604800";


fn arguments(settings: &str, tenant: &str, query: &str, retention: &str) -> Vec<String> {
    [settings, tenant, query, retention].iter().map(|text| (*text).to_owned()).collect()
}


#[test]
fn a_wrong_number_of_arguments_prints_the_usage() -> TestResult {
    let mut out = Vec::new();
    let error = run_read_cli(&[], NOW, &mut out).err().ok_or("no error")?;
    assert!(matches!(error, ReadCliError::Usage));
    assert_eq!(error.to_string(), USAGE);
    Ok(())
}


#[test]
fn each_bad_argument_is_a_named_error_before_any_connection() -> TestResult {
    let query = format!("trace={TRACE_HEX}");
    let mut out = Vec::new();
    let tenant = run_read_cli(&arguments("s.yaml", "-x", &query, WEEK), NOW, &mut out)
        .err()
        .ok_or("no error")?;
    assert!(matches!(tenant, ReadCliError::Tenant(_)));
    let retention = run_read_cli(&arguments("s.yaml", "a", &query, "week"), NOW, &mut out)
        .err()
        .ok_or("no error")?;
    assert!(matches!(retention, ReadCliError::Retention));
    let trace = run_read_cli(&arguments("s.yaml", "a", "trace=zz", WEEK), NOW, &mut out)
        .err()
        .ok_or("no error")?;
    assert!(matches!(trace, ReadCliError::Read(_)));
    let settings = run_read_cli(&arguments("/absent/s.yaml", "a", &query, WEEK), NOW, &mut out)
        .err()
        .ok_or("no error")?;
    assert!(matches!(settings, ReadCliError::Read(_)));
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_served_trace_is_printed_as_one_json_line() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let directory = tempfile::tempdir()?;
    let password = directory.path().join("reader.pw");
    write(&password, "readerpw")?;
    std::fs::set_permissions(&password, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))?;
    let settings = directory.path().join("reader.yaml");
    write(
        &settings,
        format!("url: http://127.0.0.1:{port}\nuser: span_reader\npassword_file: {}\n", password.display()),
    )?;
    let stand = serve_script(listener, vec![changed_reply(), ok_reply(lines_of(1, "x"))])?;
    let mut out = Vec::new();
    let query = format!("trace={TRACE_HEX}");
    run_read_cli(&arguments(&settings.display().to_string(), "a", &query, WEEK), NOW, &mut out)?;
    finish(stand)?;
    let text = String::from_utf8(out)?;
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("\"truncated\":false") && text.contains("\"skipped\":0"));
    Ok(())
}
