use crate::binary::{accepting, edit_then_reload, fake_with, write_site};
use crate::command_confirm::{
    approval_row, digest_of, frozen_clock, gate_rows, last_reason, pending, plant, proof_for, requested, site_now, state_of, update_action,
    with_request, Cells, REQUEST_ID,
};
use crate::commands::{audit_text, code_of, desktop_of, post, published, site_with_clock, site_with_desktop_clock, Site, DESKTOP_MODULES};
use crate::commands_scan::taken;
use crate::commands_sensitive::{admin_post, sensitive_lines, session_for, update_body, FULL};
use crate::commands_site::{commands_lines, STATUS_CREATED, STATUS_FORBIDDEN};
use crate::fixture::{body_json, call, APPROVER, COMMANDER};
use crate::remote_desktop::{desk, desktop_lines, POOL};
use crate::shell_open::{runtime_of, shell_site};
use crate::types::{PolicyEngine, PolicyFieldRow, ReadPolicy, ReloadStep, Statements, TestError, TestResult, POLICY_DURATIONS};
use agent_command::model::Action;
use axum::body::Body;
use axum::Router;
use cmdb::model::Criticality;
use core_api::routes::build_router;
use core_auth::rbac::permission_set;
use core_config::reload::{current_config, reload, ReloadOutcome};
use platform::remote_desktop::desktop_backend;
use remote_desktop::register::OPEN_SQL;
use remote_shell::approval::LIST_SQL;
use remote_shell::policy::{
    policy_of, ShellPolicy, CEILING_APPROVAL_MAX_AGE_SECONDS, CEILING_IDLE_TIMEOUT_SECONDS, CEILING_MAX_DURATION_SECONDS, CEILING_MFA_MAX_AGE_SECONDS,
};
use remote_shell::request::{CONSUME_SQL, READ_SQL};
use remote_shell::store_model::{Cell, Param};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::Semaphore;


const UPDATE: &str = "/commands/update";


const DESKTOP_PATH: &str = "/remote-desktop/sessions";


const LEVEL_KEY: &str = "approval.dual_approval_from";


/// Each duration of the file: its name, its key in the audit, its ceiling and its reader.
const DURATIONS: [PolicyFieldRow; POLICY_DURATIONS] = [
    (
        "idle_timeout_seconds",
        "policy.idle_timeout_seconds",
        CEILING_IDLE_TIMEOUT_SECONDS,
        |policy| policy.idle_timeout_seconds,
    ),
    (
        "max_duration_seconds",
        "policy.max_duration_seconds",
        CEILING_MAX_DURATION_SECONDS,
        |policy| policy.max_duration_seconds,
    ),
    (
        "mfa_max_age_seconds",
        "policy.mfa_max_age_seconds",
        CEILING_MFA_MAX_AGE_SECONDS,
        |policy| policy.mfa_max_age_seconds,
    ),
    (
        "approval_max_age_seconds",
        "policy.approval_max_age_seconds",
        CEILING_APPROVAL_MAX_AGE_SECONDS,
        |policy| policy.approval_max_age_seconds,
    ),
];


/// No value is the start of another, so a record that swaps two of them never reads as right.
const OLD_VALUES: [u64; POLICY_DURATIONS] = [811, 7_022, 113, 844];


const NEW_VALUES: [u64; POLICY_DURATIONS] = [355, 6_066, 77, 588];


const FIRST_SECONDS: u32 = 1_200;


const LOWER_SECONDS: u32 = 660;


const REQUEST_AGE: i64 = 90;


const PROOF_AGE: i64 = 5;


const APPROVAL_AGE: i64 = 60;


const SHORT_APPROVAL_AGE: u64 = 30;


const MAX_SECONDS_PARAM: usize = 5;


const FIRST_ID: &str = "11111111111111111111111111111111";


const SECOND_ID: &str = "22222222222222222222222222222222";


/// One engine of the platform over its policy file, and what its next call reads.
struct Held<'a> {
    name: &'static str,
    site: &'a Site,
    engine: PolicyEngine,
    file: PathBuf,
    next: ReadPolicy,
}


fn file_text(values: &[u64; POLICY_DURATIONS], level: &str) -> String {
    let durations: String = DURATIONS
        .iter()
        .zip(values)
        .map(|((name, _key, _ceiling, _read), seconds)| format!("{name}: {seconds}\n"))
        .collect();
    format!("{durations}dual_approval_from: {level}\n")
}


fn values_of(policy: &ShellPolicy) -> [u64; POLICY_DURATIONS] {
    DURATIONS.map(|(_name, _key, _ceiling, read)| read(policy))
}


/// `values` with the one at `place` taken from `others`.
fn with_one(values: &[u64; POLICY_DURATIONS], place: usize, others: &[u64; POLICY_DURATIONS]) -> [u64; POLICY_DURATIONS] {
    std::array::from_fn(|i| if i == place { others.get(i) } else { values.get(i) }.copied().unwrap_or(0))
}


fn desktop_held(site: &Site) -> Result<Held<'_>, TestError> {
    let runtime = desktop_of(site)?;
    let backend = desktop_backend(runtime, &site.engine, &Arc::new(Semaphore::new(POOL)));
    Ok(Held {
        name: "desktop",
        site,
        engine: Arc::clone(&runtime.policy),
        file: site.dir.path().join("desktop-policy.yaml"),
        next: Box::new(move || (backend.policy)()),
    })
}


fn approval_held(site: &Site) -> Result<Held<'_>, TestError> {
    let approval = site.runtime.approval.as_ref().ok_or("no approval runtime")?;
    let engine = Arc::clone(&approval.policy);
    Ok(Held {
        name: "commands",
        site,
        engine: Arc::clone(&approval.policy),
        file: approval.policy_file.clone(),
        next: Box::new(move || (*current_config(&engine)).clone()),
    })
}


fn shell_held(site: &Site) -> Result<Held<'_>, TestError> {
    let engine = Arc::clone(&runtime_of(site)?.policy);
    Ok(Held {
        name: "shell",
        site,
        engine: Arc::clone(&engine),
        file: site.dir.path().join("shell-policy.yaml"),
        next: Box::new(move || (*current_config(&engine)).clone()),
    })
}


fn reloaded(held: &Held<'_>, text: &str) -> Result<ReloadOutcome, TestError> {
    fs::write(&held.file, text)?;
    Ok(reload(&held.engine))
}


fn applied(key: &str) -> ReloadOutcome {
    ReloadOutcome::Applied { keys: vec![key.to_owned()] }
}


/// The `config.reload` records of this engine's file, in their order.
fn records_of(held: &Held<'_>) -> Result<Vec<Value>, TestError> {
    let target = held.file.display().to_string();
    let all: Vec<Value> = audit_text(held.site)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    Ok(all
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!("config.reload")) && record.get("target") == Some(&json!(target)))
        .collect())
}


fn parameter<'a>(record: &'a Value, name: &str) -> &'a str {
    record.pointer(&format!("/parameters/{name}")).and_then(Value::as_str).unwrap_or("none")
}


/// Starts from the old values, then changes one field at a time and runs `check` after each change.
fn each_duration_alone(held: &Held<'_>, check: &ReloadStep<'_>) -> TestResult {
    let started = reloaded(held, &file_text(&OLD_VALUES, "critical"))?;
    assert!(matches!(started, ReloadOutcome::Applied { .. }), "{}: {started:?}", held.name);
    for (place, (name, key, _ceiling, _read)) in DURATIONS.into_iter().enumerate() {
        let values = with_one(&OLD_VALUES, place, &NEW_VALUES);
        assert_eq!(reloaded(held, &file_text(&values, "critical"))?, applied(key), "{} {name}", held.name);
        check(place, &values)?;
        assert_eq!(
            reloaded(held, &file_text(&OLD_VALUES, "critical"))?,
            applied(key),
            "{} {name} back",
            held.name
        );
    }
    Ok(())
}


fn every_field_is_live(held: &Held<'_>) -> TestResult {
    each_duration_alone(held, &|place, values| {
        assert_eq!(&values_of(policy_of(&(held.next)())), values, "{} {place}", held.name);
        let records = records_of(held)?.len();
        assert_eq!(reload(&held.engine), ReloadOutcome::Unchanged, "{} {place}", held.name);
        assert_eq!(records_of(held)?.len(), records, "{} {place}", held.name);
        Ok(())
    })?;
    assert_eq!(reloaded(held, &file_text(&OLD_VALUES, "high"))?, applied(LEVEL_KEY), "{}", held.name);
    let read = (held.next)();
    assert_eq!(policy_of(&read).dual_approval_from, Criticality::High, "{}", held.name);
    assert_eq!(values_of(policy_of(&read)), OLD_VALUES, "{}", held.name);
    Ok(())
}


#[tokio::test]
async fn every_field_of_the_desktop_policy_reloads_live() -> TestResult {
    let site = desk().await?;
    every_field_is_live(&desktop_held(&site)?)
}


#[tokio::test]
async fn every_field_of_the_approval_policy_reloads_live() -> TestResult {
    let site = desk().await?;
    every_field_is_live(&approval_held(&site)?)
}


#[tokio::test]
async fn the_reload_record_names_the_duration_and_both_values() -> TestResult {
    let (site, shell) = (desk().await?, shell_site().await?);
    for held in [desktop_held(&site)?, approval_held(&site)?, shell_held(&shell)?] {
        each_duration_alone(&held, &|place, _values| {
            let (name, key, _ceiling, _read) = DURATIONS.get(place).ok_or("no field")?;
            let (old, new) = (OLD_VALUES.get(place).ok_or("no value")?, NEW_VALUES.get(place).ok_or("no value")?);
            let records = records_of(&held)?;
            let record = records.last().ok_or("no record")?;
            assert_eq!(record.get("outcome"), Some(&json!("success")), "{} {name}: {record}", held.name);
            assert_eq!(parameter(record, "result"), "applied", "{record}");
            assert_eq!(parameter(record, "changed_settings"), format!("[\"{key}\"]"), "{} {name}", held.name);
            let diff = parameter(record, "diff");
            let changed: Vec<&str> = diff
                .lines()
                .filter(|line| (line.starts_with('-') || line.starts_with('+')) && !line.contains(key))
                .collect();
            assert_eq!(changed, [format!("-{old}"), format!("+{new}")], "{} {name}: {diff}", held.name);
            Ok(())
        })?;
    }
    Ok(())
}


#[tokio::test]
async fn a_duration_out_of_bounds_keeps_the_old_policy() -> TestResult {
    let (site, shell) = (desk().await?, shell_site().await?);
    for held in [desktop_held(&site)?, approval_held(&site)?, shell_held(&shell)?] {
        reloaded(&held, &file_text(&OLD_VALUES, "critical"))?;
        let ceilings = DURATIONS.map(|(_name, _key, ceiling, _read)| ceiling);
        for (place, (name, _key, _ceiling, _read)) in DURATIONS.into_iter().enumerate() {
            for others in [[0; POLICY_DURATIONS], ceilings.map(|ceiling| ceiling + 1)] {
                let refused = reloaded(&held, &file_text(&with_one(&OLD_VALUES, place, &others), "low"))?;
                let named = format!("invalid `{name}`");
                assert!(
                    matches!(&refused, ReloadOutcome::Refused { reason } if reason.contains(&named)),
                    "{} {name}: {refused:?}",
                    held.name
                );
                let kept = (held.next)();
                assert_eq!(values_of(policy_of(&kept)), OLD_VALUES, "{} {name}", held.name);
                assert_eq!(policy_of(&kept).dual_approval_from, Criticality::Critical, "{} {name}", held.name);
                let records = records_of(&held)?;
                let record = records.last().ok_or("no record")?;
                assert_eq!(record.get("outcome"), Some(&json!("denied")), "{} {name}: {record}", held.name);
                assert!(parameter(record, "reason").contains(&named), "{record}");
            }
        }
        let highest = reloaded(&held, &file_text(&ceilings, "critical"))?;
        assert!(matches!(highest, ReloadOutcome::Applied { .. }), "{}: {highest:?}", held.name);
        assert_eq!(values_of(policy_of(&(held.next)())), ceilings, "{}", held.name);
    }
    Ok(())
}


/// The open route mounted once over the real backend; the double stands for the register alone and keeps what was asked of it.
struct Desk {
    router: Router,
    token: String,
    asked: Statements,
}


fn request_cells(id: &str, state: &str, now: i64) -> Vec<Cell> {
    vec![
        Cell::Text(id.to_owned()),
        Cell::Text("desktop".to_owned()),
        Cell::Text(APPROVER.to_owned()),
        Cell::Text("web01".to_owned()),
        Cell::Text("INC-1".to_owned()),
        Cell::Int(now - REQUEST_AGE),
        Cell::Text(state.to_owned()),
    ]
}


/// Every request is `APPROVER`'s, `REQUEST_AGE` old and approved by `COMMANDER` `APPROVAL_AGE` ago; `on_consume` runs between the decision and the order.
fn mounted_desk(site: &Site, on_consume: Option<Arc<dyn Fn() + Send + Sync>>) -> Result<Desk, TestError> {
    let now = site_now(site)?;
    let state = state_of(site)?.clone();
    let mut catalog = (*state.catalog.load_full()).clone();
    catalog.insert(APPROVER.to_owned(), permission_set(&["remote_desktop.open"]));
    catalog.insert(COMMANDER.to_owned(), permission_set(&["remote_desktop.approve"]));
    state.catalog.store(Arc::new(catalog));
    let asked: Statements = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&asked);
    let mut backend = desktop_backend(desktop_of(site)?, &site.engine, &Arc::new(Semaphore::new(POOL)));
    backend.store = Arc::new(move |scope, statement| {
        let id = match statement.params.first() {
            Some(Param::Text(id)) => id.clone(),
            _other => String::new(),
        };
        let rows = match statement.sql {
            READ_SQL => vec![request_cells(&id, "pending", now)],
            LIST_SQL => vec![vec![
                Cell::Text(COMMANDER.to_owned()),
                Cell::Int(now - APPROVAL_AGE),
                Cell::Text("desktop".to_owned()),
            ]],
            CONSUME_SQL => {
                on_consume.iter().for_each(|act| act());
                vec![request_cells(&id, "used", now)]
            }
            OPEN_SQL => vec![vec![Cell::Text("Opened".to_owned())]],
            _other => Vec::new(),
        };
        let tenant = core_pg::scope::tenant_of(&scope).to_owned();
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant, statement.sql, statement.params));
        Box::pin(async move { Ok(rows) })
    });
    Ok(Desk {
        router: build_router(state, remote_desktop::api::rd_router(backend)),
        token: session_for(site, APPROVER)?,
        asked,
    })
}


async fn open_desktop(desk: &Desk, id: &str) -> Result<(u16, String), TestError> {
    let body = Body::from(json!({ "request_id": id }).to_string());
    let response = call(&desk.router, "POST", DESKTOP_PATH, Some(&desk.token), body).await?;
    let status = response.status().as_u16();
    Ok((status, code_of(&body_json(response).await?).to_owned()))
}


/// The maximum each registered row holds, in the order of the opens.
fn row_seconds(desk: &Desk) -> Vec<i64> {
    desk.asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(_tenant, sql, _params)| *sql == OPEN_SQL)
        .filter_map(|(_tenant, _sql, params)| match params.get(MAX_SECONDS_PARAM) {
            Some(Param::Int(seconds)) => Some(*seconds),
            _other => None,
        })
        .collect()
}


fn was_used(desk: &Desk) -> bool {
    desk.asked
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|(_tenant, sql, _params)| *sql == CONSUME_SQL)
}


/// The session and the maximum of each order the agent would accept, in the order they were sent.
fn order_seconds(site: &Site) -> Result<Vec<(String, u32)>, TestError> {
    let keys = site.dir.path().join("routine-keys.yaml");
    published(site)
        .iter()
        .map(|(_subject, _headers, bytes)| match taken(&keys, bytes)?.action {
            Action::OpenDesktop { session_id, max_seconds, .. } => Ok((session_id, max_seconds)),
            other => Err(format!("not a desktop order: {other:?}").into()),
        })
        .collect()
}


fn prove_desktop(site: &Site, id: &str) -> TestResult {
    let verified_at = site_now(site)? - PROOF_AGE;
    plant(site, (APPROVER, id), proof_for(APPROVER, id, verified_at))
}


/// One duration alone in the file, all the others at their defaults.
fn one_line(held: &Held<'_>, name: &str, seconds: u64) -> Result<ReloadOutcome, TestError> {
    reloaded(held, &format!("dual_approval_from: critical\n{name}: {seconds}\n"))
}


async fn frozen_desk() -> Result<Site, TestError> {
    site_with_desktop_clock(&desktop_lines, frozen_clock).await
}


/// Refused by `code` once `name` is `short`, with nothing used, no row and no order; the same request opens once the file is put back.
async fn shorter_refuses_the_desktop((name, short, usual): (&str, u64, u64), code: &str) -> TestResult {
    let site = frozen_desk().await?;
    let held = desktop_held(&site)?;
    let desk = mounted_desk(&site, None)?;
    prove_desktop(&site, FIRST_ID)?;
    assert_eq!(one_line(&held, name, short)?, applied(&format!("policy.{name}")));
    assert_eq!(open_desktop(&desk, FIRST_ID).await?, (STATUS_FORBIDDEN, code.to_owned()));
    assert!(!was_used(&desk) && row_seconds(&desk).is_empty() && published(&site).is_empty());
    assert_eq!(one_line(&held, name, usual)?, applied(&format!("policy.{name}")));
    assert_eq!(open_desktop(&desk, FIRST_ID).await?, (STATUS_CREATED, String::new()));
    assert_eq!((row_seconds(&desk).len(), published(&site).len()), (1, 1));
    Ok(())
}


/// The same for an update of a critical machine, confirmed and approved.
async fn shorter_refuses_the_command((name, short, usual): (&str, u64, u64), code: &str, reason: &str) -> TestResult {
    let site = site_with_clock(&|dir| sensitive_lines(dir, FULL), frozen_clock).await?;
    let held = approval_held(&site)?;
    crate::command_confirm::classed(&site, "critical")?;
    let now = site_now(&site)?;
    let spec = Cells {
        created_at: now - REQUEST_AGE,
        ..pending(digest_of(&update_action())?)
    };
    requested(&site, &spec);
    gate_rows(&site).approvals = vec![approval_row(APPROVER, "command", now - APPROVAL_AGE)];
    plant(&site, (COMMANDER, REQUEST_ID), proof_for(COMMANDER, REQUEST_ID, now - PROOF_AGE))?;
    let body = with_request(update_body("agent1"), REQUEST_ID);
    assert_eq!(one_line(&held, name, short)?, applied(&format!("policy.{name}")));
    let (status, refused) = admin_post(&site, UPDATE, &body).await?;
    assert_eq!((status, code_of(&refused)), (STATUS_FORBIDDEN, code));
    assert_eq!(last_reason(&site)?, reason);
    assert!(!gate_rows(&site).seen.contains(&"consume") && published(&site).is_empty());
    assert_eq!(one_line(&held, name, usual)?, applied(&format!("policy.{name}")));
    let token = session_for(&site, COMMANDER)?;
    assert_eq!(post(&site, Some(&token), UPDATE, body.to_string()).await?.0, STATUS_CREATED);
    assert_eq!(published(&site).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_shorter_proof_age_refuses_the_next_desktop_open() -> TestResult {
    shorter_refuses_the_desktop(("mfa_max_age_seconds", 1, CEILING_MFA_MAX_AGE_SECONDS), "mfa_expired").await
}


#[tokio::test]
async fn a_shorter_proof_age_refuses_the_next_command() -> TestResult {
    let ages = ("mfa_max_age_seconds", 1, CEILING_MFA_MAX_AGE_SECONDS);
    shorter_refuses_the_command(ages, "step_up_required", "mfa_expired").await
}


#[tokio::test]
async fn a_shorter_approval_age_refuses_a_pending_desktop_and_a_pending_command() -> TestResult {
    let ages = ("approval_max_age_seconds", SHORT_APPROVAL_AGE, CEILING_APPROVAL_MAX_AGE_SECONDS);
    shorter_refuses_the_desktop(ages, "approval_required").await?;
    shorter_refuses_the_command(ages, "approval_required", "approval_invalid").await
}


#[tokio::test]
async fn a_shorter_maximum_changes_the_next_order_and_not_the_session_before_it() -> TestResult {
    let site = desk().await?;
    let held = desktop_held(&site)?;
    let desk = mounted_desk(&site, None)?;
    for (id, seconds) in [(FIRST_ID, FIRST_SECONDS), (SECOND_ID, LOWER_SECONDS)] {
        assert_eq!(
            one_line(&held, "max_duration_seconds", u64::from(seconds))?,
            applied("policy.max_duration_seconds")
        );
        prove_desktop(&site, id)?;
        assert_eq!(open_desktop(&desk, id).await?, (STATUS_CREATED, String::new()));
    }
    assert_eq!(row_seconds(&desk), [i64::from(FIRST_SECONDS), i64::from(LOWER_SECONDS)]);
    assert_eq!(
        order_seconds(&site)?,
        [(FIRST_ID.to_owned(), FIRST_SECONDS), (SECOND_ID.to_owned(), LOWER_SECONDS)]
    );
    Ok(())
}


#[tokio::test]
async fn a_change_between_the_decision_and_the_order_mixes_nothing() -> TestResult {
    let site = desk().await?;
    let held = desktop_held(&site)?;
    one_line(&held, "max_duration_seconds", u64::from(FIRST_SECONDS))?;
    let (file, engine) = (held.file.clone(), Arc::clone(&held.engine));
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&outcomes);
    let lowered: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let written = fs::write(&file, format!("max_duration_seconds: {LOWER_SECONDS}\nmfa_max_age_seconds: 1\n"));
        seen.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((written.is_ok(), reload(&engine)));
    });
    let desk = mounted_desk(&site, Some(lowered))?;
    prove_desktop(&site, FIRST_ID)?;
    assert_eq!(open_desktop(&desk, FIRST_ID).await?, (STATUS_CREATED, String::new()));
    let keys = vec!["policy.max_duration_seconds".to_owned(), "policy.mfa_max_age_seconds".to_owned()];
    assert_eq!(
        *outcomes.lock().map_err(|_poisoned| "outcomes")?,
        [(true, ReloadOutcome::Applied { keys })]
    );
    assert_eq!(row_seconds(&desk), [i64::from(FIRST_SECONDS)]);
    assert_eq!(order_seconds(&site)?, [(FIRST_ID.to_owned(), FIRST_SECONDS)]);
    prove_desktop(&site, SECOND_ID)?;
    assert_eq!(open_desktop(&desk, SECOND_ID).await?, (STATUS_FORBIDDEN, "mfa_expired".to_owned()));
    Ok(())
}


/// The served binary over a desktop site: one duration written in `name`, a SIGHUP, and the record of that very file.
fn served_change(name: &str, (field, old, new): (&str, u64, u64)) -> TestResult {
    let (fake, ca_pem) = tokio::runtime::Handle::current().block_on(fake_with(accepting()))?;
    let dir = tempfile::tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, desktop_lines(dir.path())?);
    let module_file = write_site(dir.path(), fake.port, &ca_pem, DESKTOP_MODULES, &lines)?;
    let file = dir.path().join(name);
    let edit = |place: &Path| -> TestResult { Ok(fs::write(place, format!("dual_approval_from: critical\n{field}: {new}\n"))?) };
    let marker = format!("policy.{field}");
    let audit = edit_then_reload(&module_file, &|| edit(&file), &marker)?;
    let line = audit.lines().find(|line| line.contains(&marker)).ok_or("no record")?;
    let record: Value = serde_json::from_str(line)?;
    assert_eq!(record.get("target"), Some(&json!(file.display().to_string())), "{record}");
    assert_eq!(record.get("outcome"), Some(&json!("success")), "{record}");
    let diff = parameter(&record, "diff");
    assert!(diff.contains(&format!("\n-{old}\n")) && diff.contains(&format!("\n+{new}\n")), "{diff}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_applies_a_duration_on_sighup() -> TestResult {
    let defaults = ShellPolicy::default();
    let proof: (&str, u64, u64) = ("mfa_max_age_seconds", defaults.mfa_max_age_seconds, SHORT_APPROVAL_AGE);
    let approval = ("approval_max_age_seconds", defaults.approval_max_age_seconds, SHORT_APPROVAL_AGE);
    tokio::task::block_in_place(|| {
        served_change("desktop-policy.yaml", proof)?;
        served_change("approval-policy.yaml", approval)
    })
}
