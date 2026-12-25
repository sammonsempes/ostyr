use crate::serve::{env_with, RECORDED_DECOY, TOKEN_TEXT};
use crate::support::{
    answer, count_of, drain, fill_pattern, fixed_clock, hex_of, new_script, store_key, write_secret, Script, CLOCK_SECONDS, FILL_BYTE, KEY_FILL,
    OTHER_KEY_FILL, USER,
};
use core_api::zitadel_login::CallLimits;
use core_audit::log::append_declared;
use core_audit::model::{NewEntry, Record};
use core_audit::verify::verify;
use data_encoding::BASE64URL_NOPAD;
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::HttpResponse;
use passkey_enrol::cli::{
    check_user_usable, fault_refusal, finish_line, is_command, link_prefix, lock_file, open_audit_file, open_racing, parse_arguments, parse_ttl,
    prepare, run_cli, run_command, run_issue, Deps, CLI_AUDIT_FILE, DEFAULT_TTL_MINUTES, LOCK_ATTEMPTS, LOCK_PAUSE_MILLIS, PRODUCTION,
    REASON_PRINT_FAILED, REASON_REVOKED,
};
use passkey_enrol::code::digest_of;
use passkey_enrol::error::{CliError, EnrolError, ServeError, ZitadelFault};
use passkey_enrol::limits::MAX_USER_ID_CHARS;
use passkey_enrol::seal::{code_key, sign_code};
use passkey_enrol::settings::EnrolSettings;
use passkey_enrol::store::{INSERT_SQL, REVOKE_USER_SQL};
use pg_fake::fake::{Fake, Reply};
use serde_json::{json, Value};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::runtime::Builder;


const KEY_CASES: usize = 3;


const ORG_ACME: &str = "280000000000000001";


const USER_MACHINE: &str = "280000000000000002";


const USER_OTHER_ORG: &str = "280000000000000003";


const USER_INACTIVE: &str = "280000000000000004";


const USER_FAILS: &str = "280000000000000005";


const USER_MISSING: &str = "280000000000000006";


const ORG_OTHER: &str = "280000000000000099";


const LINK_START: &str = "https://ostyr.example.test/enrol#acme.";


const O_PATH: i32 = 0o10_000_000;


const PARALLEL_RUNS: usize = 5;


const PARALLEL_ATTEMPTS: u32 = 5_000;


const TENANT_FULL: i64 = 64;


const FIVE_MINUTES_SECONDS: i64 = 300;


const SECONDS_IN_HOUR: i64 = 3_600;


const TWICE: usize = 2;


const THRICE: usize = 3;


const CODE_BYTES: usize = 32;


const MINUTES_MIN: u64 = 5;


const MINUTES_MAX: u64 = 1_440;


const MINUTES_SIXTY: u64 = 60;


const OWNER_MODE: u32 = 0o600;


const TEST_LOCK_ATTEMPTS: u32 = 2;


const SERVICE_AUDIT: &str = "audit.log";


fn reply(status: StatusCode, body: &Value) -> Result<HttpResponse, io::Error> {
    let mut response = Response::new(body.to_string().into_bytes());
    *response.status_mut() = status;
    Ok(response)
}


fn user_body(user: &str, organisation: &str, state: &str, kind: &str) -> Value {
    json!({"user": {"userId": user, "state": state, "details": {"resourceOwner": organisation}, kind: {}}})
}


pub fn stand_in(request: Request<Vec<u8>>, _limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let user = request.uri().path().rsplit('/').next().unwrap_or("").to_owned();
    let bearer = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == format!("Bearer {TOKEN_TEXT}"));
    if !bearer || request.method().as_str() != "GET" || !request.uri().path().starts_with("/v2/users/") {
        reply(StatusCode::UNAUTHORIZED, &json!({}))
    } else if user == USER_MACHINE {
        reply(StatusCode::OK, &user_body(&user, ORG_ACME, "USER_STATE_ACTIVE", "machine"))
    } else if user == USER_OTHER_ORG {
        reply(StatusCode::OK, &user_body(&user, ORG_OTHER, "USER_STATE_ACTIVE", "human"))
    } else if user == USER_INACTIVE {
        reply(StatusCode::OK, &user_body(&user, ORG_ACME, "USER_STATE_INACTIVE", "human"))
    } else if user == USER_FAILS {
        reply(StatusCode::INTERNAL_SERVER_ERROR, &json!({}))
    } else if user == USER_MISSING {
        reply(StatusCode::NOT_FOUND, &json!({}))
    } else {
        reply(StatusCode::OK, &user_body(&user, ORG_ACME, "USER_STATE_ACTIVE", "human"))
    }
}


pub fn builder(_settings: &EnrolSettings) -> Result<core_api::types::ZitadelHttpFn, ServeError> {
    Ok(Box::new(stand_in))
}


pub fn refusing_builder(_settings: &EnrolSettings) -> Result<core_api::types::ZitadelHttpFn, ServeError> {
    Err(ServeError::Usage)
}


pub fn append_unless_issued(
    log: &core_audit::log::AuditLog<File>,
    entry: NewEntry,
    declared: &[&str],
) -> Result<Record, core_audit::error::AuditError> {
    if entry.parameters.get("reason").is_some_and(|reason| reason == "issued") {
        Err(core_audit::error::AuditError::LogPoisoned)
    } else {
        append_declared(log, entry, declared)
    }
}


pub fn append_unless_print_failed(
    log: &core_audit::log::AuditLog<File>,
    entry: NewEntry,
    declared: &[&str],
) -> Result<Record, core_audit::error::AuditError> {
    if entry.parameters.get("reason").is_some_and(|reason| reason == REASON_PRINT_FAILED) {
        Err(core_audit::error::AuditError::LogPoisoned)
    } else {
        append_declared(log, entry, declared)
    }
}


pub fn append_unless_revoked(
    log: &core_audit::log::AuditLog<File>,
    entry: NewEntry,
    declared: &[&str],
) -> Result<Record, core_audit::error::AuditError> {
    if entry.parameters.get("reason").is_some_and(|reason| reason == REASON_REVOKED) {
        Err(core_audit::error::AuditError::LogPoisoned)
    } else {
        append_declared(log, entry, declared)
    }
}


pub fn deps() -> Deps {
    Deps {
        build_http: builder,
        append: append_declared::<File>,
        open: open_audit_file,
        clock: fixed_clock,
        fill: fill_pattern,
        generate_key: crate::decoy::fixed_point,
        lock_attempts: PARALLEL_ATTEMPTS,
        lock_pause: Duration::from_millis(1),
    }
}


struct Rig {
    dir: TempDir,
    arguments: Vec<String>,
    fake: Fake,
    script: Arc<Script>,
}


async fn rig_with(wrap: fn(Arc<Script>, Arc<AtomicUsize>, &str) -> Reply) -> Result<Rig, Box<dyn Error>> {
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let counter = Arc::new(AtomicUsize::new(0));
    let dir = tempdir()?;
    let env = env_with(
        dir.path(),
        Arc::new(move |sql| wrap(Arc::clone(&handler_script), Arc::clone(&counter), sql)),
    )
    .await?;
    Ok(Rig {
        dir,
        arguments: env.arguments,
        fake: env.fake,
        script,
    })
}


fn plain(script: Arc<Script>, _counter: Arc<AtomicUsize>, sql: &str) -> Reply {
    answer(&script, sql)
}


fn second_revoke_fails(script: Arc<Script>, counter: Arc<AtomicUsize>, sql: &str) -> Reply {
    if sql == REVOKE_USER_SQL && counter.fetch_add(1, Ordering::SeqCst) >= 1 {
        Reply::Error("XX000")
    } else {
        answer(&script, sql)
    }
}


async fn rig() -> Result<Rig, Box<dyn Error>> {
    rig_with(plain).await
}


fn command(rig: &Rig, verb: &str, tenant: &str, user: &str, extra: &[&str]) -> Vec<String> {
    let mut arguments = vec![verb.to_owned()];
    arguments.extend(rig.arguments.iter().cloned());
    arguments.push(tenant.to_owned());
    arguments.push(user.to_owned());
    arguments.extend(extra.iter().map(|text| (*text).to_owned()));
    arguments
}


struct Ran {
    code: u8,
    out: String,
    err: String,
}


async fn ran(arguments: &[String], parts: &Deps) -> Result<Ran, Box<dyn Error>> {
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = run_command(arguments, parts, (&mut out, &mut err)).await?;
    Ok(Ran {
        code,
        out: String::from_utf8(out)?,
        err: String::from_utf8(err)?,
    })
}


fn cli_log(rig: &Rig) -> PathBuf {
    rig.dir.path().join(CLI_AUDIT_FILE)
}


fn records(rig: &Rig) -> Result<Vec<Value>, Box<dyn Error>> {
    let text = fs::read_to_string(cli_log(rig)).unwrap_or_else(|error| error.to_string());
    text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn reasons(rig: &Rig) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(records(rig)?
        .iter()
        .filter_map(|record| record.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn statements(rig: &mut Rig) -> Vec<String> {
    drain(&mut rig.fake.statements)
}


fn refusal(arguments: &[&str]) -> Result<CliError, Box<dyn Error>> {
    let owned: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
    match parse_arguments(&owned) {
        Err(error) => Ok(error),
        Ok(request) => Err(format!("accepted: {request:?}").into()),
    }
}


#[test]
fn the_command_line_grammar_refuses_every_other_shape() -> Result<(), Box<dyn Error>> {
    assert!(matches!(refusal(&[])?, CliError::Usage));
    assert!(matches!(refusal(&["serve", "m", "e", "acme", USER])?, CliError::Usage));
    assert!(matches!(refusal(&["issue", "m", "e", "acme"])?, CliError::Usage));
    assert!(matches!(
        refusal(&["revoke", "m", "e", "acme", USER, "--ttl-minutes", "60"])?,
        CliError::Usage
    ));
    assert!(matches!(refusal(&["issue", "m", "e", "acme", USER, "--ttl", "60"])?, CliError::Usage));
    assert!(matches!(
        refusal(&["issue", "m", "e", "acme", "--ttl-minutes", "60", USER])?,
        CliError::Usage
    ));
    assert!(matches!(
        refusal(&["issue", "m", "e", "acme", USER, "--ttl-minutes", "60", "x"])?,
        CliError::Usage
    ));
    assert!(matches!(refusal(&["issue", "-m", "e", "acme", USER])?, CliError::Argument));
    assert!(matches!(refusal(&["issue", "m", "-e", "acme", USER])?, CliError::Argument));
    assert!(matches!(refusal(&["issue", "m", "e", "-x", USER])?, CliError::Argument));
    assert!(matches!(refusal(&["revoke", "m", "e", "acme", "-1"])?, CliError::Argument));
    assert!(matches!(refusal(&["issue", "m", "e", "a.b", USER])?, CliError::InvalidTenant));
    assert!(matches!(refusal(&["issue", "m", "e", "all", USER])?, CliError::InvalidTenant));
    assert!(matches!(refusal(&["issue", "m", "e", "a b", USER])?, CliError::InvalidTenant));
    assert!(matches!(refusal(&["issue", "m", "e", "acme", "abc"])?, CliError::InvalidUser));
    assert!(matches!(refusal(&["issue", "m", "e", "acme", ""])?, CliError::InvalidUser));
    assert!(matches!(
        refusal(&["issue", "m", "e", "acme", &"1".repeat(MAX_USER_ID_CHARS + 1)])?,
        CliError::InvalidUser
    ));
    Ok(())
}


#[test]
fn the_lifetime_is_one_to_four_ascii_digits_from_five_to_1440() -> Result<(), Box<dyn Error>> {
    for text in ["0", "4", "1441", "+60", "1e3", "1000000000", "00005", "", "-5", "\u{ff15}", " 60", "60 "] {
        assert!(matches!(parse_ttl(text), Err(CliError::InvalidTtl)), "{text:?}");
        assert!(matches!(
            refusal(&["issue", "m", "e", "acme", USER, "--ttl-minutes", text])?,
            CliError::InvalidTtl
        ));
    }
    assert_eq!(parse_ttl("5")?, MINUTES_MIN);
    assert_eq!(parse_ttl("1440")?, MINUTES_MAX);
    assert_eq!(parse_ttl("0060")?, MINUTES_SIXTY);
    let request = parse_arguments(&["issue", "m", "e", "acme", USER].map(str::to_owned))?;
    assert_eq!(request.ttl_minutes, DEFAULT_TTL_MINUTES);
    Ok(())
}


#[test]
fn only_the_two_command_words_select_the_command_mode() -> Result<(), Box<dyn Error>> {
    assert!(is_command(&["issue".to_owned()]));
    assert!(is_command(&["revoke".to_owned(), "x".to_owned()]));
    assert!(!is_command(&["module.yaml".to_owned(), "enrol.yaml".to_owned()]));
    assert!(!is_command(&["Issue".to_owned()]));
    assert!(!is_command(&[]));
    Ok(())
}


#[test]
fn the_link_is_built_from_the_canonical_origin_and_every_byte_is_checked() -> Result<(), Box<dyn Error>> {
    assert_eq!(link_prefix("https://OSTYR.example.test:443/", "acme")?, LINK_START);
    assert_eq!(
        link_prefix("https://ostyr.example.test/.", "a_b-c")?,
        "https://ostyr.example.test/enrol#a_b-c."
    );
    assert!(matches!(link_prefix("https://[::1]", "acme"), Err(CliError::Link)));
    assert!(matches!(link_prefix("data:text/plain,x", "acme"), Err(CliError::Link)));
    assert!(matches!(link_prefix("not a url", "acme"), Err(CliError::Link)));
    assert!(matches!(link_prefix("https://ostyr.example.test", "ac me"), Err(CliError::Link)));
    assert!(matches!(link_prefix("https://ostyr.example.test", "ac'me"), Err(CliError::Link)));
    Ok(())
}


#[test]
fn a_zitadel_fault_is_a_named_refusal() -> Result<(), Box<dyn Error>> {
    assert!(matches!(fault_refusal(ZitadelFault::NotUsable), CliError::UserNotUsable));
    assert!(matches!(fault_refusal(ZitadelFault::Unavailable), CliError::ZitadelUnavailable));
    assert!(matches!(fault_refusal(ZitadelFault::Options), CliError::ZitadelUnavailable));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn issue_prints_exactly_one_link_line_and_audits_it_in_the_cli_log_only() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let arguments = command(&rig, "issue", "acme", USER, &[]);
    let result = ran(&arguments, &deps()).await?;
    assert_eq!(result.code, 0, "{}", result.err);
    assert_eq!(result.err, "");
    let code = result.out.strip_prefix(LINK_START).ok_or("the link does not start with the prefix")?;
    assert_eq!(code.trim_end(), BASE64URL_NOPAD.encode(&[FILL_BYTE; CODE_BYTES]));
    assert_eq!(result.out.lines().count(), 1);
    assert!(result.out.ends_with('\n'));
    let seen = statements(&mut rig);
    assert_eq!(count_of(&seen, REVOKE_USER_SQL), 1);
    assert_eq!(count_of(&seen, "INSERT"), 1);
    let written = records(&rig)?;
    assert_eq!(written.len(), 1);
    let first = written.first().ok_or("no record")?;
    assert_eq!(first.pointer("/action").and_then(Value::as_str), Some("enrol.issue"));
    assert_eq!(first.pointer("/actor_id").and_then(Value::as_str), Some("passkey-enrol-cli"));
    assert_eq!(first.pointer("/target").and_then(Value::as_str), Some(USER));
    assert_eq!(first.pointer("/outcome").and_then(Value::as_str), Some("success"));
    assert_eq!(first.pointer("/parameters/reason").and_then(Value::as_str), Some("issued"));
    assert_eq!(first.pointer("/parameters/tenant").and_then(Value::as_str), Some("acme"));
    let expires = CLOCK_SECONDS + SECONDS_IN_HOUR;
    assert_eq!(
        first.pointer("/parameters/expires_unix").and_then(Value::as_str),
        Some(expires.to_string().as_str())
    );
    assert!(!rig.dir.path().join(SERVICE_AUDIT).exists());
    let raw = fs::read_to_string(cli_log(&rig))?;
    assert!(!raw.contains(code.trim_end()));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_lifetime_flag_sets_the_expiry_and_the_default_is_an_hour() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let arguments = command(&rig, "issue", "acme", USER, &["--ttl-minutes", "5"]);
    assert_eq!(ran(&arguments, &deps()).await?.code, 0);
    let written = records(&rig)?;
    let first = written.first().ok_or("no record")?;
    let expires = CLOCK_SECONDS + FIVE_MINUTES_SECONDS;
    assert_eq!(
        first.pointer("/parameters/expires_unix").and_then(Value::as_str),
        Some(expires.to_string().as_str())
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_user_that_is_not_an_active_human_of_the_tenant_organisation_is_refused_before_any_row_or_audit() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    for user in [USER_MACHINE, USER_OTHER_ORG, USER_INACTIVE, USER_FAILS, USER_MISSING] {
        let arguments = command(&rig, "issue", "acme", user, &[]);
        let result = ran(&arguments, &deps()).await?;
        assert_eq!(result.code, 1, "{user}");
        assert_eq!(result.out, "");
        assert_eq!(result.err.lines().count(), 1);
        assert!(statements(&mut rig).is_empty(), "{user}");
        assert!(!cli_log(&rig).exists(), "{user}");
    }
    let machine = ran(&command(&rig, "issue", "acme", USER_MACHINE, &[]), &deps()).await?;
    assert!(machine.err.contains("not an active human"));
    let down = ran(&command(&rig, "issue", "acme", USER_FAILS, &[]), &deps()).await?;
    assert!(down.err.contains("unavailable"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_tenant_outside_the_settings_a_failing_transport_and_bad_settings_refuse_before_any_io() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let unknown = ran(&command(&rig, "issue", "initech", USER, &[]), &deps()).await?;
    assert_eq!((unknown.code, unknown.out.as_str()), (1, ""));
    assert!(unknown.err.contains("not in the enrolment settings"));
    let transport = ran(
        &command(&rig, "issue", "acme", USER, &[]),
        &Deps {
            build_http: refusing_builder,
            ..deps()
        },
    )
    .await?;
    assert_eq!((transport.code, transport.out.as_str()), (1, ""));
    assert!(transport.err.contains("transport"));
    let enrol = rig.arguments.get(1).ok_or("no enrol file")?.clone();
    fs::write(&enrol, "not: [valid")?;
    let broken = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((broken.code, broken.out.as_str()), (1, ""));
    assert!(broken.err.starts_with("settings: "));
    assert!(statements(&mut rig).is_empty());
    assert!(!cli_log(&rig).exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_module_without_an_audit_log_and_a_missing_module_refuse() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let module = rig.arguments.first().ok_or("no module file")?.clone();
    let text = fs::read_to_string(&module)?;
    let kept: Vec<&str> = text.lines().filter(|line| !line.contains("audit_log")).collect();
    fs::write(&module, format!("{}\n", kept.join("\n")))?;
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!(result.code, 1);
    assert!(result.err.contains("audit_log") || result.err.starts_with("settings: "), "{}", result.err);
    fs::remove_file(&module)?;
    let missing = ran(&command(&rig, "revoke", "acme", USER, &[]), &deps()).await?;
    assert_eq!((missing.code, missing.out.as_str()), (1, ""));
    assert!(missing.err.starts_with("settings: "));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_full_tenant_is_a_named_refusal_with_nothing_printed_or_audited() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    *crate::support::locked(&rig.script.count) = Some(TENANT_FULL);
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert!(result.err.contains("maximum number of open enrolment codes"));
    assert!(reasons(&rig)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_printed_when_the_commit_fails() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    crate::support::locked(&rig.script.failing).push(("COMMIT", "XX000"));
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert!(reasons(&rig)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_missing_table_is_a_named_refusal_and_no_migration_runs() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    crate::support::locked(&rig.script.failing).push(("passkey_enrolment_codes", "42P01"));
    let issued = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((issued.code, issued.out.as_str()), (1, ""));
    assert!(issued.err.contains("table does not exist"));
    let revoked = ran(&command(&rig, "revoke", "acme", USER, &[]), &deps()).await?;
    assert_eq!(revoked.code, 1);
    assert!(revoked.err.contains("table does not exist"));
    let seen = statements(&mut rig);
    assert_eq!(count_of(&seen, "CREATE TABLE"), 0);
    assert_eq!(count_of(&seen, "schema_migrations"), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_table_from_before_the_signature_is_a_named_refusal_and_prints_no_link() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    crate::support::locked(&rig.script.failing).push(("code_mac", "42703"));
    let issued = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((issued.code, issued.out.as_str()), (1, ""));
    assert!(issued.err.contains("table is of an older version"), "{}", issued.err);
    assert!(reasons(&rig)?.is_empty());
    Ok(())
}


fn inserted(rig: &mut Rig) -> Result<String, Box<dyn Error>> {
    let seen = statements(rig);
    let insert = seen.iter().position(|statement| statement == INSERT_SQL).ok_or("no insert")?;
    Ok(seen.get(insert + 1).ok_or("no parameters")?.clone())
}


fn expected_insert(fill: u8, out: &str) -> Result<String, Box<dyn Error>> {
    let digest = digest_of(out.trim_end().strip_prefix(LINK_START).ok_or("no link")?);
    let expires = CLOCK_SECONDS + SECONDS_IN_HOUR;
    let mac = sign_code(&code_key(&store_key(fill))?, ("acme", USER), &digest, expires);
    Ok(format!(
        "PARAMS acme|{USER}|oid17:{}|{expires}|oid17:{}",
        hex_of(&digest),
        hex_of(mac.as_ref())
    ))
}


#[tokio::test(flavor = "multi_thread")]
async fn issue_signs_with_the_key_file_of_the_module_as_it_is_at_that_run() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let arguments = command(&rig, "issue", "acme", USER, &[]);
    let first = ran(&arguments, &deps()).await?;
    assert_eq!(inserted(&mut rig)?, expected_insert(KEY_FILL, &first.out)?);
    write_secret(&rig.dir.path().join("store.key"), &[OTHER_KEY_FILL; CODE_BYTES])?;
    let second = ran(&arguments, &deps()).await?;
    assert_eq!(inserted(&mut rig)?, expected_insert(OTHER_KEY_FILL, &second.out)?);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_that_cannot_sign_refuses_issue_before_any_io_and_never_a_revocation() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let key_file = rig.dir.path().join("store.key");
    let cases: [(&[u8], &str); KEY_CASES] = [
        (&[0; CODE_BYTES], "holds no key that can sign"),
        (&[KEY_FILL; CODE_BYTES - 1], "cannot read the key that signs"),
        (&[], "cannot read the key that signs"),
    ];
    for (bytes, text) in cases {
        write_secret(&key_file, bytes)?;
        let refused = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
        assert_eq!((refused.code, refused.out.as_str()), (1, ""));
        assert!(refused.err.contains(text), "{}", refused.err);
    }
    fs::remove_file(&key_file)?;
    let absent = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
    assert!(absent.err.contains("cannot read the key that signs"), "{}", absent.err);
    assert!(statements(&mut rig).is_empty());
    let revoked = ran(&command(&rig, "revoke", "acme", USER, &[]), &deps()).await?;
    assert_eq!(revoked.code, 0, "{}", revoked.err);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_module_that_the_service_refuses_signs_nothing() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let module = rig.arguments.first().ok_or("no module file")?.clone();
    let text = fs::read_to_string(&module)?;
    let kept: Vec<&str> = text.lines().filter(|line| !line.contains("key_file")).collect();
    fs::write(&module, format!("{}\n", kept.join("\n")))?;
    let refused = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((refused.code, refused.out.as_str()), (1, ""));
    assert!(refused.err.contains("cannot read the key that signs"), "{}", refused.err);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn any_other_store_failure_and_an_unreachable_database_keep_their_own_fixed_text() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    crate::support::locked(&rig.script.failing).push(("passkey_enrolment_codes", "XX000"));
    let failed = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!(failed.code, 1);
    assert!(
        failed.err.starts_with("database refused") || failed.err.starts_with("the database refused"),
        "{}",
        failed.err
    );
    fs::remove_file(rig.dir.path().join("pg.pass"))?;
    let unreachable = ran(&command(&rig, "revoke", "acme", USER, &[]), &deps()).await?;
    assert_eq!(unreachable.code, 1);
    assert!(unreachable.err.starts_with("database: "), "{}", unreachable.err);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_audit_withdraws_the_code_and_prints_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let result = ran(
        &command(&rig, "issue", "acme", USER, &[]),
        &Deps {
            append: append_unless_issued,
            ..deps()
        },
    )
    .await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), TWICE);
    assert!(reasons(&rig)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_audit_and_a_failing_withdrawal_still_print_nothing_and_exit_1() -> Result<(), Box<dyn Error>> {
    let mut rig = rig_with(second_revoke_fails).await?;
    let result = ran(
        &command(&rig, "issue", "acme", USER, &[]),
        &Deps {
            append: append_unless_issued,
            ..deps()
        },
    )
    .await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert!(result.err.contains("audit log"));
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), TWICE);
    Ok(())
}


struct Failing {
    flush_only: bool,
}


impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.flush_only {
            Ok(bytes.len())
        } else {
            Err(io::Error::other("closed pipe"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush refused"))
    }
}


async fn print_fails(rig: &Rig, flush_only: bool, parts: &Deps) -> Result<(u8, String), Box<dyn Error>> {
    let arguments = command(rig, "issue", "acme", USER, &[]);
    let mut err: Vec<u8> = Vec::new();
    let mut out = Failing { flush_only };
    let code = run_command(&arguments, parts, (&mut out, &mut err)).await?;
    Ok((code, String::from_utf8(err)?))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_write_or_flush_failure_withdraws_the_code_and_audits_print_failed() -> Result<(), Box<dyn Error>> {
    for flush_only in [false, true] {
        let mut rig = rig().await?;
        let (code, err) = print_fails(&rig, flush_only, &deps()).await?;
        assert_eq!(code, 1);
        assert!(err.contains("cannot print the link"), "{err}");
        assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), TWICE);
        assert_eq!(reasons(&rig)?, vec!["issued".to_owned(), "print_failed".to_owned()]);
        let failure = records(&rig)?;
        assert_eq!(
            failure.get(1).and_then(|record| record.pointer("/outcome")).and_then(Value::as_str),
            Some("failure")
        );
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_print_audit_is_logged_and_the_exit_is_still_1() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (code, _err) = print_fails(
        &rig,
        false,
        &Deps {
            append: append_unless_print_failed,
            ..deps()
        },
    )
    .await?;
    assert_eq!(code, 1);
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), TWICE);
    assert_eq!(reasons(&rig)?, vec!["issued".to_owned()]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn with_stdout_closed_the_write_lands_on_dev_null_and_the_code_stays_issued() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let arguments = command(&rig, "issue", "acme", USER, &[]);
    let mut sink = OpenOptions::new().write(true).open("/dev/null")?;
    let mut err: Vec<u8> = Vec::new();
    let code = run_command(&arguments, &deps(), (&mut sink, &mut err)).await?;
    assert_eq!(code, 0);
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), 1);
    assert_eq!(reasons(&rig)?, vec!["issued".to_owned()]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn revoke_never_calls_zitadel_and_audits_the_revocation() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let parts = Deps {
        build_http: refusing_builder,
        ..deps()
    };
    for user in [USER, USER_MISSING, USER_MACHINE] {
        let result = ran(&command(&rig, "revoke", "acme", user, &[]), &parts).await?;
        assert_eq!((result.code, result.out.as_str(), result.err.as_str()), (0, "", ""), "{user}");
    }
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), THRICE);
    let written = records(&rig)?;
    assert_eq!(written.len(), THRICE);
    let first = written.first().ok_or("no record")?;
    assert_eq!(first.pointer("/action").and_then(Value::as_str), Some("enrol.revoke"));
    assert_eq!(first.pointer("/parameters/reason").and_then(Value::as_str), Some("revoked"));
    assert!(first.pointer("/parameters/expires_unix").is_none());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_revoke_audit_exits_1_after_the_revocation() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let result = ran(
        &command(&rig, "revoke", "acme", USER, &[]),
        &Deps {
            append: append_unless_revoked,
            ..deps()
        },
    )
    .await?;
    assert_eq!(result.code, 1);
    assert_eq!(count_of(&statements(&mut rig), REVOKE_USER_SQL), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_held_audit_lock_refuses_with_the_named_busy_error_before_any_database_work() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let held = open_audit_file(&cli_log(&rig))?;
    held.try_lock()?;
    let impatient = Deps {
        lock_attempts: TEST_LOCK_ATTEMPTS,
        lock_pause: Duration::ZERO,
        ..deps()
    };
    let issued = ran(&command(&rig, "issue", "acme", USER, &[]), &impatient).await?;
    assert_eq!((issued.code, issued.out.as_str()), (1, ""));
    assert!(issued.err.contains("cli audit log busy"), "{}", issued.err);
    let revoked = ran(&command(&rig, "revoke", "acme", USER, &[]), &impatient).await?;
    assert!(revoked.err.contains("cli audit log busy"));
    assert!(statements(&mut rig).is_empty());
    drop(held);
    let patient = Deps {
        lock_attempts: PARALLEL_ATTEMPTS,
        lock_pause: Duration::from_millis(1),
        ..deps()
    };
    let again = ran(&command(&rig, "issue", "acme", USER, &[]), &patient).await?;
    assert_eq!(again.code, 0, "{}", again.err);
    Ok(())
}


#[test]
fn a_lock_that_fails_for_another_reason_is_its_own_error() -> Result<(), Box<dyn Error>> {
    let path = OpenOptions::new().read(true).custom_flags(O_PATH).open("/dev/null")?;
    assert!(matches!(lock_file(&path, 1, Duration::ZERO), Err(CliError::Lock(_))));
    let plain = tempdir()?;
    let file = File::create(plain.path().join("x"))?;
    assert!(lock_file(&file, 1, Duration::ZERO).is_ok());
    assert!(matches!(lock_file(&file, 0, Duration::ZERO), Err(CliError::AuditBusy)));
    Ok(())
}


fn parallel_run(arguments: Vec<String>) -> Result<u8, Box<dyn Error + Send + Sync>> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let parts = Deps {
        lock_attempts: PARALLEL_ATTEMPTS,
        lock_pause: Duration::from_millis(1),
        ..deps()
    };
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let code = runtime.block_on(run_command(&arguments, &parts, (&mut out, &mut err)))?;
    if code == 0 {
        Ok(code)
    } else {
        Err(String::from_utf8_lossy(&err).into_owned().into())
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn parallel_runs_are_all_audited_and_the_chain_stays_intact() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let arguments = command(&rig, "issue", "acme", USER, &[]);
    let codes: Vec<Result<u8, Box<dyn Error + Send + Sync>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..PARALLEL_RUNS).map(|_run| scope.spawn(|| parallel_run(arguments.clone()))).collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_else(|_panic| Err("a run panicked".into())))
            .collect()
    });
    for code in codes {
        assert_eq!(code.map_err(|error| error.to_string())?, 0);
    }
    let report = verify(BufReader::new(File::open(cli_log(&rig))?), None)?;
    assert_eq!(report.records, PARALLEL_RUNS);
    Ok(())
}


fn point_audit_at(rig: &Rig, target: &str) -> Result<(), Box<dyn Error>> {
    let module = rig.arguments.first().ok_or("no module file")?;
    let text = fs::read_to_string(module)?;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if line.contains("audit_log:") {
                format!("  audit_log: {target}")
            } else {
                line.to_owned()
            }
        })
        .collect();
    fs::write(module, format!("{}\n", lines.join("\n")))?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_cli_never_writes_the_service_audit_log_by_text_or_by_file_identity() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    point_audit_at(&rig, &format!("{}/{CLI_AUDIT_FILE}", rig.dir.path().display()))?;
    let same_text = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((same_text.code, same_text.out.as_str()), (1, ""));
    assert!(same_text.err.contains("audit log path is refused"), "{}", same_text.err);
    assert!(!cli_log(&rig).exists());
    point_audit_at(&rig, &format!("{}/{SERVICE_AUDIT}", rig.dir.path().display()))?;
    std::os::unix::fs::symlink(CLI_AUDIT_FILE, rig.dir.path().join(SERVICE_AUDIT))?;
    let linked = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((linked.code, linked.out.as_str()), (1, ""));
    assert!(linked.err.contains("audit log path is refused"), "{}", linked.err);
    assert!(statements(&mut rig).is_empty());
    assert_eq!(fs::metadata(cli_log(&rig))?.len(), 0);
    fs::remove_file(rig.dir.path().join(SERVICE_AUDIT))?;
    fs::hard_link(cli_log(&rig), rig.dir.path().join(SERVICE_AUDIT))?;
    let hard = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((hard.code, hard.out.as_str()), (1, ""));
    assert!(hard.err.contains("links, expected one"), "{}", hard.err);
    assert!(statements(&mut rig).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_cli_log_whose_chain_is_broken_is_refused_before_any_database_work() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let mut options = OpenOptions::new();
    let mut broken = options.write(true).create_new(true).mode(OWNER_MODE).open(cli_log(&rig))?;
    broken.write_all(b"not a record\n")?;
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert!(result.err.starts_with("the CLI audit log: "), "{}", result.err);
    assert!(statements(&mut rig).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_database_settings_file_that_is_broken_or_a_password_that_is_missing_refuses_issue_after_the_user_check() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    fs::remove_file(rig.dir.path().join("pg.pass"))?;
    let missing = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((missing.code, missing.out.as_str()), (1, ""));
    assert!(missing.err.starts_with("database: "), "{}", missing.err);
    fs::write(rig.dir.path().join("pg.yaml"), "not: [valid")?;
    let broken = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((broken.code, broken.out.as_str()), (1, ""));
    assert!(broken.err.starts_with("settings: "), "{}", broken.err);
    assert!(reasons(&rig)?.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_origin_or_base_url_that_cannot_be_used_refuses_before_any_io() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let request = parse_arguments(&command(&rig, "issue", "acme", USER, &[]))?;
    let mut prepared = prepare(&request)?;
    prepared.settings.rp_origin = "data:text/plain,x".to_owned();
    let mut out: Vec<u8> = Vec::new();
    let bad_origin = run_issue(&request, &prepared, &deps(), &mut out).await;
    assert!(matches!(bad_origin, Err(CliError::Link)));
    prepared.settings.rp_origin = "https://ostyr.example.test".to_owned();
    prepared.settings.zitadel_base_url = "http://plain.example.test".to_owned();
    assert!(matches!(check_user_usable(&prepared, &request, builder), Err(CliError::Settings(_))));
    assert!(out.is_empty());
    assert!(statements(&mut rig).is_empty());
    assert!(!cli_log(&rig).exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_service_log_that_cannot_be_judged_and_a_symlinked_cli_log_refuse() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    std::os::unix::fs::symlink(SERVICE_AUDIT, rig.dir.path().join(SERVICE_AUDIT))?;
    let loop_result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((loop_result.code, loop_result.out.as_str()), (1, ""));
    assert!(loop_result.err.contains("cannot judge the audit log files"), "{}", loop_result.err);
    fs::remove_file(rig.dir.path().join(SERVICE_AUDIT))?;
    fs::remove_file(cli_log(&rig))?;
    fs::write(rig.dir.path().join("elsewhere"), "")?;
    std::os::unix::fs::symlink("elsewhere", cli_log(&rig))?;
    let linked = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((linked.code, linked.out.as_str()), (1, ""));
    assert!(linked.err.starts_with("the CLI audit log: "), "{}", linked.err);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_audit_log_with_no_parent_directory_is_refused() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    point_audit_at(&rig, "/")?;
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!((result.code, result.out.as_str()), (1, ""));
    assert!(result.err.contains("audit log path is refused"), "{}", result.err);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_link_follows_the_canonical_origin_of_the_settings() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let enrol = rig.arguments.get(1).ok_or("no enrol file")?;
    let text = fs::read_to_string(enrol)?;
    fs::write(
        enrol,
        text.replace("rp_origin: https://ostyr.example.test", "rp_origin: https://OSTYR.example.test:443/"),
    )?;
    let result = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!(result.code, 0, "{}", result.err);
    assert!(result.out.starts_with(LINK_START), "{}", result.out);
    Ok(())
}


#[test]
fn the_finishing_line_is_one_fixed_line_and_the_exit_code() -> Result<(), Box<dyn Error>> {
    let mut err: Vec<u8> = Vec::new();
    assert_eq!(finish_line(Ok(()), &mut err)?, 0);
    assert!(err.is_empty());
    assert_eq!(finish_line(Err(CliError::Usage), &mut err)?, 1);
    assert!(String::from_utf8(err)?.starts_with("usage: "));
    let store = CliError::Store(EnrolError::TenantFull);
    assert!(store.to_string().contains("maximum number"));
    Ok(())
}


#[test]
fn production_parts_use_the_service_limits() -> Result<(), Box<dyn Error>> {
    assert_eq!(PRODUCTION.lock_attempts, LOCK_ATTEMPTS);
    assert_eq!(PRODUCTION.lock_pause, Duration::from_millis(LOCK_PAUSE_MILLIS));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_mode_installs_the_stderr_log_once_and_refuses_a_second_install() -> Result<(), Box<dyn Error>> {
    let mut out: Vec<u8> = Vec::new();
    let mut err: Vec<u8> = Vec::new();
    let first = run_cli(&["issue".to_owned()], (&mut out, &mut err)).await?;
    let second = run_cli(&["issue".to_owned()], (&mut out, &mut err)).await?;
    assert_eq!((first, second), (1, 1));
    let text = String::from_utf8(err)?;
    assert!(text.contains("usage: "));
    assert!(text.contains("cannot install the log subscriber"));
    assert!(out.is_empty());
    Ok(())
}


pub fn lose_the_creation_race(path: &Path) -> Result<File, CliError> {
    if path.exists() {
        open_audit_file(path)
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(OWNER_MODE)
            .open(path)
            .map_err(|error| CliError::Audit(error.into()))?;
        Err(CliError::Audit(io::Error::from(io::ErrorKind::AlreadyExists).into()))
    }
}


pub fn always_exists(_path: &Path) -> Result<File, CliError> {
    Err(CliError::Audit(io::Error::from(io::ErrorKind::AlreadyExists).into()))
}


pub fn always_denied(_path: &Path) -> Result<File, CliError> {
    Err(CliError::Audit(io::Error::from(io::ErrorKind::PermissionDenied).into()))
}


#[test]
fn a_creation_race_is_retried_once_and_any_other_open_failure_is_final() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("raced.log");
    assert!(open_racing(&path, lose_the_creation_race).is_ok());
    assert!(matches!(open_racing(&path, always_exists), Err(CliError::Audit(_))));
    assert!(matches!(open_racing(&path, always_denied), Err(CliError::Audit(_))));
    Ok(())
}


fn refusing_deps() -> Deps {
    Deps {
        build_http: refusing_builder,
        ..deps()
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn issue_refuses_the_recorded_decoy_before_any_zitadel_call_row_or_audit() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let decoy = ran(&command(&rig, "issue", "acme", RECORDED_DECOY, &[]), &refusing_deps()).await?;
    assert_eq!((decoy.code, decoy.out.as_str()), (1, ""));
    assert_eq!(decoy.err.lines().count(), 1);
    assert!(decoy.err.contains("the decoy user cannot be enrolled"));
    assert!(!decoy.err.contains(RECORDED_DECOY));
    assert!(statements(&mut rig).is_empty());
    assert!(!cli_log(&rig).exists());
    let normal = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
    assert!(normal.err.contains("transport"));
    let issued = ran(&command(&rig, "issue", "acme", USER, &[]), &deps()).await?;
    assert_eq!(issued.code, 0);
    assert_eq!(issued.out.lines().count(), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn spellings_of_the_decoy_id_are_refused_by_the_grammar_before_the_comparison() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let spaced = format!(" {RECORDED_DECOY}");
    let trailing = format!("{RECORDED_DECOY} ");
    let encoded = RECORDED_DECOY.replace('2', "%32");
    let wide = RECORDED_DECOY.replacen('2', "\u{ff12}", 1);
    for variant in [spaced, trailing, encoded, wide] {
        let result = ran(&command(&rig, "issue", "acme", &variant, &[]), &refusing_deps()).await?;
        assert_eq!(result.code, 1, "{variant}");
        assert!(result.err.contains("the user id is refused"), "{variant}");
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_or_decoyless_recorded_file_refuses_every_issue_by_name() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let recorded = rig.dir.path().join("recorded.yaml");
    let missing_key = format!("enrol_user_id: {USER}\nenrol_pat_id: 400000000000000002\n");
    let oversized = "x".repeat(usize::try_from(passkey_enrol::limits::RECORDED_FILE_MAX)? + 1);
    for text in [
        String::new(),
        missing_key,
        oversized,
        "\u{e9}".to_owned(),
        "decoy_user_id: 5\n".to_owned(),
    ] {
        fs::write(&recorded, &text)?;
        let result = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
        assert_eq!((result.code, result.out.as_str()), (1, ""));
        assert!(result.err.contains("the decoy user is not recorded"));
        assert!(!result.err.contains("transport"));
    }
    fs::remove_file(&recorded)?;
    let absent = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
    assert!(absent.err.contains("the decoy user is not recorded"));
    fs::create_dir(&recorded)?;
    let directory = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
    assert!(directory.err.contains("the decoy user is not recorded"));
    fs::remove_dir(&recorded)?;
    fs::write(rig.dir.path().join("target.yaml"), "decoy_user_id: 5\n")?;
    std::os::unix::fs::symlink(rig.dir.path().join("target.yaml"), &recorded)?;
    let linked = ran(&command(&rig, "issue", "acme", USER, &[]), &refusing_deps()).await?;
    assert!(linked.err.contains("the decoy user is not recorded"));
    assert!(statements(&mut rig).is_empty());
    assert!(!cli_log(&rig).exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn revoke_stays_allowed_for_the_decoy() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let result = ran(&command(&rig, "revoke", "acme", RECORDED_DECOY, &[]), &refusing_deps()).await?;
    assert_eq!(result.code, 0);
    assert_eq!(reasons(&rig)?, vec![REASON_REVOKED.to_owned()]);
    Ok(())
}
