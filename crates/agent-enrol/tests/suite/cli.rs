use crate::support::{answer, count_of, drain, fill_failing, fill_pattern, locked, pg_text, rig, rig_with, Rig, CODE, DEADLINE, TENANT};
use agent_enrol::cli::{check_tenant, finish_code, issue_audited, issue_entry, parse_arguments, parse_ttl, run_with, IssueRequest, Tools};
use agent_enrol::error::CliError;
use agent_enrol::store::{COUNT_SQL, INSERT_SQL};
use core_audit::log::{append_declared, genesis_log};
use core_pg::error::PgError;
use data_encoding::HEXLOWER;
use pg_fake::fake::Reply;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::timeout;


const MAX_MINUTES: &str = "1440";


const MAX_MINUTES_VALUE: u32 = 1_440;


const DEFAULT_MINUTES: u32 = 60;


const SEVEN_MINUTES: u32 = 7;


const FIVE_MINUTES: u32 = 5;


const TOO_MANY_MINUTES: &str = "1441";


const LONG_TENANT: usize = 65;


const FIRST_LINE_BYTES: usize = 5;


const SECOND_LINE_BYTES: usize = 33;


const FAILURE: &str = "XX000";


const FUNCTIONS_MARKER: &str = "FROM pg_catalog.pg_proc";


const HANG_GUARD: Duration = Duration::from_secs(60);


pub struct FailAfter {
    pub limit: usize,
    pub written: usize,
}


impl Write for FailAfter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.written + bytes.len() > self.limit {
            Err(io::Error::other("closed"))
        } else {
            self.written += bytes.len();
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub struct Files {
    pub settings: PathBuf,
    pub audit: PathBuf,
    pub digest: String,
}


fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}


pub fn files(rig: &Rig) -> Result<Files, Box<dyn Error>> {
    let dir = rig.dir.path();
    let pg = dir.join("pg.yaml");
    fs::write(&pg, pg_text(dir, rig.fake.port, &rig.ca_pem)?)?;
    let ca = dir.join("platform-ca.pem");
    fs::write(&ca, &rig.ca_pem)?;
    let audit = dir.join("audit.log");
    let settings = dir.join("enrol.yaml");
    fs::write(
        &settings,
        format!(
            "pg_settings: {}\nca_file: {}\naudit_log: {}\n",
            pg.display(),
            ca.display(),
            audit.display()
        ),
    )?;
    let der = CertificateDer::from_pem_slice(rig.ca_pem.as_bytes())?;
    Ok(Files {
        settings,
        audit,
        digest: HEXLOWER.encode(&Sha256::digest(der.as_ref())),
    })
}


pub fn arguments(files: &Files, rest: &[&str]) -> Vec<String> {
    let mut all = vec!["--settings".to_owned(), files.settings.display().to_string()];
    all.extend(strings(rest));
    all
}


async fn ran(files: &Files, rest: &[&str]) -> (Result<(), CliError>, String) {
    let mut out = Vec::new();
    let result = run_with(&arguments(files, rest), &mut out, fill_pattern).await;
    (result, String::from_utf8_lossy(&out).into_owned())
}


#[tokio::test]
async fn issue_code_prints_the_tenant_the_code_and_the_ca_digest_and_audits_without_the_code() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    let (result, printed) = ran(&files, &["issue-code", TENANT, "--ttl", "5"]).await;
    result?;
    assert_eq!(printed, format!("{TENANT}\n{CODE}\n{}\n", files.digest));
    let statements = drain(&mut rig.fake.statements);
    assert!(statements.iter().any(|statement| statement == INSERT_SQL));
    assert!(statements
        .iter()
        .any(|statement| statement.starts_with("PARAMS acme|oid17:") && statement.ends_with("|300")));
    let audit = fs::read_to_string(&files.audit)?;
    assert_eq!(audit.lines().count(), 1);
    assert!(audit.contains("\"action\":\"enrol.code.issue\""));
    assert!(audit.contains("\"tenant\":\"acme\""));
    assert!(audit.contains("\"module\":\"agent-enrol\""));
    assert!(audit.contains("\"ttl_minutes\":\"5\""));
    assert!(!audit.contains(CODE));
    assert!(!audit.contains(&files.digest));
    assert!(!statements.iter().any(|statement| statement.contains(CODE)));
    Ok(())
}


#[tokio::test]
async fn the_default_lifetime_is_sixty_minutes_and_the_maximum_is_accepted() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    ran(&files, &["issue-code", TENANT]).await.0?;
    let first = drain(&mut rig.fake.statements);
    assert!(first
        .iter()
        .any(|statement| statement.starts_with("PARAMS acme|oid17:") && statement.ends_with("|3600")));
    ran(&files, &["issue-code", TENANT, "--ttl", MAX_MINUTES]).await.0?;
    let second = drain(&mut rig.fake.statements);
    assert!(second
        .iter()
        .any(|statement| statement.starts_with("PARAMS acme|oid17:") && statement.ends_with("|86400")));
    ran(&files, &["issue-code", TENANT, "--ttl", "1"]).await.0?;
    let third = drain(&mut rig.fake.statements);
    assert!(third
        .iter()
        .any(|statement| statement.starts_with("PARAMS acme|oid17:") && statement.ends_with("|60")));
    Ok(())
}


#[tokio::test]
async fn a_refused_command_line_touches_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    let long = "a".repeat(LONG_TENANT);
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["issue-code"],
        vec!["issue-code", TENANT, "--ttl"],
        vec!["issue-code", TENANT, "--tll", "5"],
        vec!["issue-code", TENANT, "5"],
        vec!["issue-codes", TENANT],
        vec!["issue-code", "-x"],
        vec!["issue-code", "platform"],
        vec!["issue-code", "a.b"],
        vec!["issue-code", "a b"],
        vec!["issue-code", "", "--ttl", "5"],
        vec!["issue-code", &long],
        vec!["issue-code", TENANT, "--ttl", "0"],
        vec!["issue-code", TENANT, "--ttl", TOO_MANY_MINUTES],
        vec!["issue-code", TENANT, "--ttl", "+5"],
        vec!["issue-code", TENANT, "--ttl", "-1"],
        vec!["issue-code", TENANT, "--ttl", "5 "],
        vec!["issue-code", TENANT, "--ttl", ""],
        vec!["issue-code", TENANT, "--ttl", "00005"],
        vec!["issue-code", TENANT, "--ttl", "1e2"],
    ];
    for case in cases {
        let (result, printed) = ran(&files, &case).await;
        assert!(result.is_err(), "{case:?}");
        assert_eq!(printed, "", "{case:?}");
    }
    assert_eq!(drain(&mut rig.fake.statements), Vec::<String>::new());
    assert!(!files.audit.exists());
    Ok(())
}


#[test]
fn the_tenant_and_the_lifetime_follow_their_grammars() -> Result<(), Box<dyn Error>> {
    assert!(check_tenant("acme").is_ok());
    assert!(check_tenant("a-b_c9").is_ok());
    ["", "-x", "platform", "all", "a.b", "a b", "a/b", "\u{e9}", &"a".repeat(LONG_TENANT)]
        .iter()
        .for_each(|bad| assert!(matches!(check_tenant(bad), Err(CliError::Tenant)), "{bad}"));
    assert_eq!(parse_ttl("1")?, 1);
    assert_eq!(parse_ttl(MAX_MINUTES)?, MAX_MINUTES_VALUE);
    assert_eq!(parse_ttl("0060")?, DEFAULT_MINUTES);
    ["", "0", TOO_MANY_MINUTES, "+5", "-5", " 5", "5 ", "1.5", "99999", "a"]
        .iter()
        .for_each(|bad| assert!(matches!(parse_ttl(bad), Err(CliError::Ttl)), "{bad}"));
    Ok(())
}


#[test]
fn the_settings_flag_is_optional_and_the_command_is_exact() -> Result<(), Box<dyn Error>> {
    let default = parse_arguments(&strings(&["issue-code", TENANT]))?;
    assert_eq!(default.settings, PathBuf::from("/etc/ostyr-agent-enrol/enrol.yaml"));
    assert_eq!((default.tenant.as_str(), default.ttl_minutes), (TENANT, DEFAULT_MINUTES));
    let flagged = parse_arguments(&strings(&["--settings", "/x/e.yaml", "issue-code", TENANT, "--ttl", "7"]))?;
    assert_eq!(flagged.settings, PathBuf::from("/x/e.yaml"));
    assert_eq!(flagged.ttl_minutes, SEVEN_MINUTES);
    assert!(matches!(parse_arguments(&strings(&["--settings", "/x/e.yaml"])), Err(CliError::Usage)));
    assert!(matches!(parse_arguments(&strings(&["--settings"])), Err(CliError::Usage)));
    assert!(matches!(
        parse_arguments(&strings(&["--other", "/x", "issue-code", TENANT])),
        Err(CliError::Usage)
    ));
    assert!(matches!(
        parse_arguments(&strings(&["issue-code", TENANT, "--ttl", "5", "x"])),
        Err(CliError::Usage)
    ));
    Ok(())
}


#[tokio::test]
async fn every_failure_before_the_database_leaves_it_untouched() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    let dir = rig.dir.path().to_path_buf();
    let good = fs::read_to_string(&files.settings)?;
    let broken = [
        ("missing settings", dir.join("absent.yaml"), None),
        (
            "bad settings",
            files.settings.clone(),
            Some("pg_settings: relative\nca_file: /x\naudit_log: /y\n".to_owned()),
        ),
        ("bad ca", files.settings.clone(), Some(good.replace("platform-ca.pem", "absent.pem"))),
        ("bad pg settings", files.settings.clone(), Some(good.replace("pg.yaml", "absent-pg.yaml"))),
        (
            "bad audit log",
            files.settings.clone(),
            Some(good.replace("audit.log", "no-dir/audit.log")),
        ),
    ];
    for (name, settings, replacement) in broken {
        let target = dir.join(format!("case-{}.yaml", name.replace(' ', "-")));
        fs::write(&target, replacement.unwrap_or_else(|| good.clone()))?;
        let chosen = if name == "missing settings" { settings } else { target };
        let mut out = Vec::new();
        let args = strings(&["--settings", &chosen.display().to_string(), "issue-code", TENANT]);
        let result = run_with(&args, &mut out, fill_pattern).await;
        assert!(result.is_err(), "{name}");
        assert!(out.is_empty(), "{name}");
    }
    assert_eq!(drain(&mut rig.fake.statements), Vec::<String>::new());
    Ok(())
}


#[tokio::test]
async fn a_database_refusal_prints_nothing_and_writes_no_audit_record() -> Result<(), Box<dyn Error>> {
    for failing in ["COMMIT", INSERT_SQL] {
        let rig = rig().await?;
        let files = files(&rig)?;
        locked(&rig.script.failing).push((failing, FAILURE));
        let (result, printed) = ran(&files, &["issue-code", TENANT]).await;
        assert!(matches!(result, Err(CliError::Enrol(_))), "{failing}");
        assert_eq!(printed, "");
        assert_eq!(fs::read_to_string(&files.audit)?, "");
    }
    let rig = rig().await?;
    let files = files(&rig)?;
    *locked(&rig.script.count) = Some(agent_enrol::limits::MAX_OPEN_CODES_PER_TENANT);
    let (full, printed) = ran(&files, &["issue-code", TENANT]).await;
    assert!(matches!(full, Err(CliError::Enrol(agent_enrol::error::EnrolError::TenantFull))));
    assert_eq!(printed, "");
    locked(&rig.script.failing).push((COUNT_SQL, FAILURE));
    let (counted, _) = ran(&files, &["issue-code", TENANT]).await;
    assert!(counted.is_err());
    Ok(())
}


#[tokio::test]
async fn a_failing_migration_stops_before_any_issue() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    locked(&rig.script.failing).push(("schema_migrations", FAILURE));
    let (result, printed) = ran(&files, &["issue-code", TENANT]).await;
    assert!(matches!(result, Err(CliError::Pg(_))));
    assert_eq!(printed, "");
    assert!(!drain(&mut rig.fake.statements).iter().any(|statement| statement == INSERT_SQL));
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_issues_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let files = files(&rig)?;
    let mut out = Vec::new();
    let result = run_with(&arguments(&files, &["issue-code", TENANT]), &mut out, fill_failing).await;
    assert!(matches!(result, Err(CliError::Enrol(_))));
    assert!(out.is_empty());
    assert!(!drain(&mut rig.fake.statements).iter().any(|statement| statement == INSERT_SQL));
    Ok(())
}


fn tools<Audit: Write>() -> Tools<Audit> {
    Tools {
        fill: fill_pattern,
        append: append_declared::<Audit>,
    }
}


fn request() -> IssueRequest {
    IssueRequest {
        settings: PathBuf::from("/unused"),
        tenant: TENANT.to_owned(),
        ttl_minutes: FIVE_MINUTES,
    }
}


#[tokio::test]
async fn a_code_whose_audit_record_cannot_be_written_is_never_printed() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let audit = genesis_log(FailAfter { limit: 0, written: 0 });
    let mut out = Vec::new();
    let result = issue_audited(&rig.client, &audit, &request(), "digest", &mut out, tools(), DEADLINE).await;
    assert!(matches!(result, Err(CliError::Audit(_))));
    assert!(out.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_closed_output_is_a_named_error_at_each_of_the_three_lines() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = FIRST_LINE_BYTES;
    let second = FIRST_LINE_BYTES + SECOND_LINE_BYTES;
    for limit in [0, first, second] {
        let audit = genesis_log(Vec::new());
        let mut out = FailAfter { limit, written: 0 };
        let result = issue_audited(&rig.client, &audit, &request(), "digest", &mut out, tools(), DEADLINE).await;
        assert!(matches!(result, Err(CliError::Output(_))), "{limit}");
        assert_eq!(out.written, limit, "{limit}");
    }
    Ok(())
}


#[test]
fn the_audit_entry_names_the_tenant_and_the_lifetime_only() -> Result<(), Box<dyn Error>> {
    let entry = issue_entry(TENANT, FIVE_MINUTES);
    assert_eq!(entry.action, "enrol.code.issue");
    assert_eq!(
        (entry.tenant.as_str(), entry.target.as_str(), entry.module.as_str()),
        (TENANT, TENANT, "agent-enrol")
    );
    assert_eq!(entry.parameters.len(), 1);
    assert_eq!(entry.parameters.get("ttl_minutes").map(String::as_str), Some("5"));
    assert!(entry.justification.is_none());
    Ok(())
}


#[test]
fn the_exit_status_is_zero_or_one_with_the_fixed_text_on_the_error_stream() -> Result<(), Box<dyn Error>> {
    let mut quiet = Vec::new();
    assert_eq!(finish_code(Ok(()), &mut quiet)?, 0);
    assert!(quiet.is_empty());
    let mut text = Vec::new();
    assert_eq!(finish_code(Err(CliError::Ttl), &mut text)?, 1);
    assert_eq!(String::from_utf8_lossy(&text), "--ttl is an integer from 1 to 1440 minutes\n");
    let mut closed = FailAfter { limit: 0, written: 0 };
    assert!(finish_code(Err(CliError::Ttl), &mut closed).is_err());
    Ok(())
}


#[tokio::test]
async fn an_unrepaired_function_ends_the_command_at_the_first_read() -> Result<(), Box<dyn Error>> {
    let mut rig = rig_with(|script, sql| {
        if sql.contains(FUNCTIONS_MARKER) {
            Reply::Rows(vec![vec!["planted()".to_owned(), String::new()]])
        } else {
            answer(script, sql)
        }
    })
    .await?;
    let files = files(&rig)?;
    let (result, printed) = timeout(HANG_GUARD, ran(&files, &["issue-code", TENANT])).await?;
    assert!(matches!(
        result,
        Err(CliError::Pg(PgError::FunctionSearchPath { total: 1, functions })) if functions == "planted()"
    ));
    assert!(printed.is_empty());
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, FUNCTIONS_MARKER), 1);
    assert_eq!(count_of(&statements, INSERT_SQL), 0);
    Ok(())
}
