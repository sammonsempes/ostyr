use crate::hold::{Capture, ANCHOR};
use crate::support::{
    alerts_of, code_of, forward_mail, options, plain_mail, report, rows_of, site, tenant_key, Db, CREATED, FIXED_MICROS, OK_STATUS, OTHER_TENANT,
    SECOND, SERVER_ERROR, TENANT, TOKEN,
};
use crate::types::TestResult;
use alerts::entity::EntityText;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::store::{check_alert, check_summary, MAX_ENTITY_CHARS, MAX_SUMMARY_BYTES};
use core_pg::scope::tenant_scope;
use phishing_report::model::{AttachmentInfo, AuthVerdicts, LevelInfo, Triage, UrlHit};
use phishing_report::raise::{
    auth_word, build_alert, closed, event_time, named, reporter_entity, sender_domain, yes_no, REPORT_REASONS, RULE_UNVERIFIED, RULE_VERIFIED,
    TITLE_UNVERIFIED, TITLE_VERIFIED, UNPARSED,
};
use phishing_report::report_error::ReportError;
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};


const MARK: &str = "raise-marker-5d21c8e0";


const LONG_DOMAIN: usize = 10_000;


const LONG_ADDRESS: usize = 290;


const RECEIVED_TEXT: &str = "2023-11-14T22:13:20Z";


fn level(sender: &str) -> LevelInfo {
    LevelInfo {
        level: 0,
        sender: Some(sender.to_owned()),
        return_path: None,
        subject: None,
        senders: Vec::new(),
        auth: AuthVerdicts::default(),
    }
}


fn verified(address: &str) -> Triage {
    Triage {
        reporter: "forward".to_owned(),
        levels: vec![level(address)],
        ..Triage::default()
    }
}


fn unverified(sender: &str) -> Triage {
    Triage {
        reporter: "external".to_owned(),
        sender: Some(sender.to_owned()),
        levels: vec![level(sender)],
        ..Triage::default()
    }
}


fn built(tenant: &str, triage: &Triage) -> Result<Alert, ReportError> {
    build_alert(tenant, "record-1", triage, FIXED_MICROS)
}


fn doc_of(db: &Db, index: usize) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
    Ok(alerts_of(db).get(index).ok_or("no alert")?.1.clone())
}


fn text_of<'a>(doc: &'a Value, key: &str) -> Result<&'a str, Box<dyn std::error::Error + Send + Sync>> {
    Ok(doc.get(key).and_then(Value::as_str).ok_or("missing field")?)
}


fn summary_of(doc: &Value) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
    Ok(serde_json::from_str(text_of(doc, "summary")?)?)
}


fn max_clock() -> i64 {
    i64::MAX
}


#[tokio::test]
async fn a_stored_record_raises_one_alert_with_the_fixed_fields() -> TestResult {
    let fixture = site(options())?;
    let (status, body) = report(&fixture.router, TOKEN, &forward_mail(1, "alice@corp.test")).await?;
    assert_eq!(status, CREATED);
    let id = body.pointer("/id").and_then(Value::as_str).ok_or("no id")?.to_owned();
    assert_eq!(alerts_of(&fixture.db).len(), 1);
    let doc = doc_of(&fixture.db, 0)?;
    assert_eq!(text_of(&doc, "rule_id")?, RULE_VERIFIED);
    assert_eq!(text_of(&doc, "rule_title")?, TITLE_VERIFIED);
    assert_eq!(text_of(&doc, "severity")?, "medium");
    assert_eq!(text_of(&doc, "event_time")?, RECEIVED_TEXT);
    assert_eq!(text_of(&doc, "user_name")?, "alice@corp.test");
    assert!(doc.get("host_name").is_some_and(Value::is_null));
    assert_eq!(text_of(&doc, "id")?, alert_id(TENANT, RULE_VERIFIED, std::slice::from_ref(&id)));
    assert_eq!(doc.pointer("/event_ids/0").and_then(Value::as_str), Some(id.as_str()));
    assert_eq!(alerts_of(&fixture.db).first().ok_or("none")?.0, tenant_key(TENANT)?);
    let summary = summary_of(&doc)?;
    assert_eq!(summary.get("record").and_then(Value::as_str), Some(id.as_str()));
    assert_eq!(summary.get("reporter_verified").and_then(Value::as_str), Some("yes"));
    assert_eq!(summary.get("sender_domain").and_then(Value::as_str), Some("evil.test"));
    assert_eq!(summary.get("dmarc").and_then(Value::as_str), Some("unknown"));
    Ok(())
}


#[tokio::test]
async fn an_unverified_report_has_no_user_and_its_own_rule() -> TestResult {
    let fixture = site(options())?;
    let (status, _) = report(&fixture.router, TOKEN, &plain_mail(1, "alice@corp.test")).await?;
    assert_eq!(status, CREATED);
    let doc = doc_of(&fixture.db, 0)?;
    assert_eq!(text_of(&doc, "rule_id")?, RULE_UNVERIFIED);
    assert_eq!(text_of(&doc, "rule_title")?, TITLE_UNVERIFIED);
    assert!(doc.get("user_name").is_some_and(Value::is_null));
    assert_eq!(summary_of(&doc)?.get("reporter_verified").and_then(Value::as_str), Some("no"));
    Ok(())
}


#[tokio::test]
async fn a_retry_is_200_and_the_alert_stays_one() -> TestResult {
    let fixture = site(options())?;
    let mail = forward_mail(1, "alice@corp.test");
    report(&fixture.router, TOKEN, &mail).await?;
    let (status, _) = report(&fixture.router, TOKEN, &mail).await?;
    assert_eq!(status, OK_STATUS);
    assert_eq!(alerts_of(&fixture.db).len(), 1);
    assert_eq!(fixture.db.alert_statements.load(Ordering::SeqCst), SECOND);
    Ok(())
}


#[tokio::test]
async fn a_failed_alert_is_500_with_the_record_kept_and_the_retry_raises_it() -> TestResult {
    let fixture = site(options())?;
    let mail = forward_mail(1, "alice@corp.test");
    fixture.db.fail_alerts.store(true, Ordering::SeqCst);
    let (status, body) = report(&fixture.router, TOKEN, &mail).await?;
    assert_eq!((status, code_of(&body).as_str()), (SERVER_ERROR, "alert_failed"));
    assert_eq!(rows_of(&fixture.db).len(), 1);
    assert!(alerts_of(&fixture.db).is_empty());
    fixture.db.fail_alerts.store(false, Ordering::SeqCst);
    let (again, _) = report(&fixture.router, TOKEN, &mail).await?;
    assert_eq!(again, OK_STATUS);
    assert_eq!(alerts_of(&fixture.db).len(), 1);
    assert_eq!(rows_of(&fixture.db).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_clock_outside_the_calendar_is_alert_failed_and_the_record_is_kept() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let writer = captured.clone();
            move || writer.clone()
        })
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut late = options();
    late.clock = max_clock;
    let fixture = site(late)?;
    let mail = format!("From: {MARK}@evil.test\nSubject: {MARK}\n\nvisit http://{MARK}.test/\n");
    let (status, body) = report(&fixture.router, TOKEN, mail.as_bytes()).await?;
    assert_eq!((status, code_of(&body).as_str()), (SERVER_ERROR, "alert_failed"));
    assert_eq!(rows_of(&fixture.db).len(), 1);
    assert!(alerts_of(&fixture.db).is_empty());
    let log = String::from_utf8(captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert!(log.contains("phishing alert not built") && log.contains("alert_failed"), "{log}");
    assert!(!log.contains(MARK), "{log}");
    Ok(())
}


#[tokio::test]
async fn an_alert_the_cap_dropped_is_still_a_201_with_the_record_stored() -> TestResult {
    let fixture = site(options())?;
    fixture.db.zero_new_alerts.store(true, Ordering::SeqCst);
    let (status, _) = report(&fixture.router, TOKEN, &plain_mail(1, "a@evil.test")).await?;
    assert_eq!(status, CREATED);
    assert_eq!(rows_of(&fixture.db).len(), 1);
    assert!(alerts_of(&fixture.db).is_empty());
    assert_eq!(fixture.db.alert_statements.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn the_same_bytes_from_two_tenants_give_two_alerts_under_their_own_tenant() -> TestResult {
    let shared = Arc::new(Db::default());
    let mut first = options();
    first.db = Arc::clone(&shared);
    let mut second = options();
    second.db = Arc::clone(&shared);
    second.tenant = OTHER_TENANT;
    let (first_site, second_site) = (site(first)?, site(second)?);
    let mail = forward_mail(1, "alice@corp.test");
    report(&first_site.router, TOKEN, &mail).await?;
    report(&second_site.router, TOKEN, &mail).await?;
    let held = alerts_of(&shared);
    assert_eq!(held.len(), SECOND);
    let tenants: Vec<&String> = held.iter().map(|entry| &entry.0).collect();
    assert_eq!(tenants, vec![&tenant_key(TENANT)?, &tenant_key(OTHER_TENANT)?]);
    assert_ne!(text_of(&doc_of(&shared, 0)?, "id")?, text_of(&doc_of(&shared, 1)?, "id")?);
    let alert = built(TENANT, &verified("a@corp.test"))?;
    assert_eq!(alert.tenant, TENANT);
    assert_ne!(alert.id, built(OTHER_TENANT, &verified("a@corp.test"))?.id);
    Ok(())
}


#[tokio::test]
async fn the_production_entry_point_raises_the_alert() -> TestResult {
    let mut production = options();
    production.production = true;
    let fixture = site(production)?;
    report(&fixture.router, TOKEN, &plain_mail(1, "a@evil.test")).await?;
    assert_eq!(alerts_of(&fixture.db).len(), 1);
    Ok(())
}


#[test]
fn the_user_is_set_only_for_a_verified_forward() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let external = built(TENANT, &unverified("ceo@corp.test"))?;
    assert_eq!(external.user_name, None);
    assert_eq!(external.rule_id, RULE_UNVERIFIED);
    check_alert(&scope, &external)?;
    let forward = built(TENANT, &verified("Alice@Corp.Test"))?;
    assert_eq!(forward.user_name.as_deref(), Some("alice@corp.test"));
    assert_eq!(forward.rule_id, RULE_VERIFIED);
    assert_eq!(forward.severity, Severity::Medium);
    check_alert(&scope, &forward)?;
    Ok(())
}


#[test]
fn a_long_verified_address_gives_a_cut_named_entity_that_the_store_accepts() -> TestResult {
    let address = format!("{}@corp.test", "a".repeat(LONG_ADDRESS));
    let alert = built(TENANT, &verified(&address))?;
    let user = alert.user_name.clone().ok_or("no user")?;
    assert!(user.chars().count() <= MAX_ENTITY_CHARS && user.contains("[cut sha256:"), "{user}");
    check_alert(&tenant_scope(TENANT)?, &alert)?;
    Ok(())
}


#[test]
fn only_a_named_entity_is_a_user() -> TestResult {
    assert_eq!(named(EntityText::Named("x".to_owned())).as_deref(), Some("x"));
    assert_eq!(named(EntityText::Absent), None);
    assert_eq!(named(EntityText::TooLong), None);
    assert_eq!(reporter_entity("unverified"), None);
    assert_eq!(reporter_entity("a@corp.test").as_deref(), Some("a@corp.test"));
    Ok(())
}


#[test]
fn a_hostile_message_puts_nothing_of_its_own_in_the_alert() -> TestResult {
    let mut triage = unverified(&format!("{MARK}@evil.test"));
    triage.return_path = Some(format!("{MARK}@evil.test"));
    triage.subject = Some(MARK.to_owned());
    triage.senders = vec![MARK.to_owned()];
    triage.urls = vec![UrlHit {
        level: 0,
        url: format!("http://{MARK}.test/"),
    }];
    triage.attachments = vec![AttachmentInfo {
        level: 0,
        file_name: Some(MARK.to_owned()),
        content_type: MARK.to_owned(),
        size: 1,
        sha256: MARK.to_owned(),
    }];
    triage.levels = vec![LevelInfo {
        subject: Some(MARK.to_owned()),
        ..level(MARK)
    }];
    let alert = built(TENANT, &triage)?;
    assert!(!format!("{alert:?}").contains(MARK), "{alert:?}");
    assert!(alert.summary.text.contains("\"urls\":1"));
    check_alert(&tenant_scope(TENANT)?, &alert)?;
    Ok(())
}


#[test]
fn a_sender_domain_is_kept_only_when_it_is_strict_ascii() -> TestResult {
    let long = format!("x@{}.test", "a".repeat(LONG_DOMAIN));
    for sender in [
        long.as_str(),
        "x@evil\u{202e}.test",
        "x@evil_.test",
        "x@evil",
        "x@e\u{fe}vil.test",
        "nobody",
        "x@evil.test.",
    ] {
        assert_eq!(sender_domain(&unverified(sender)), UNPARSED, "{sender}");
        let alert = built(TENANT, &unverified(sender))?;
        assert!(alert.summary.text.contains("\"sender_domain\":\"unparsed\""));
        assert!(!alert.summary.truncated);
        check_summary(&alert.summary)?;
        assert!(alert.summary.text.len() <= MAX_SUMMARY_BYTES);
    }
    assert_eq!(sender_domain(&Triage::default()), UNPARSED);
    assert_eq!(sender_domain(&unverified("x@y@Evil.Test")), "evil.test");
    Ok(())
}


#[test]
fn every_authentication_word_is_a_fixed_word() -> TestResult {
    assert_eq!(auth_word("pass"), "pass");
    assert_eq!(auth_word("conflict"), "conflict");
    assert_eq!(auth_word("unknown"), "unknown");
    assert_eq!(auth_word(&format!("pass {MARK}")), "other");
    assert_eq!(closed("inline_forward", &REPORT_REASONS), "inline_forward");
    assert_eq!(closed(MARK, &REPORT_REASONS), "other");
    let mut triage = unverified("a@evil.test");
    triage.auth.spf = MARK.to_owned();
    triage.auth.dkim = "fail".to_owned();
    triage.auth.reason = Some(MARK.to_owned());
    let alert = built(TENANT, &triage)?;
    assert!(!alert.summary.text.contains(MARK));
    assert!(alert.summary.text.contains("\"spf\":\"other\"") && alert.summary.text.contains("\"auth_reason\":\"other\""));
    triage.auth.reason = Some("no_trusted_header".to_owned());
    assert!(built(TENANT, &triage)?.summary.text.contains("\"auth_reason\":\"no_trusted_header\""));
    assert_eq!(yes_no(true), "yes");
    assert_eq!(yes_no(false), "no");
    Ok(())
}


#[test]
fn a_time_the_calendar_cannot_hold_is_refused_and_never_panics() -> TestResult {
    assert_eq!(event_time(FIXED_MICROS)?, RECEIVED_TEXT);
    assert!(matches!(event_time(i64::MAX), Err(ReportError::AlertBuild)));
    assert!(matches!(event_time(i64::MIN), Err(ReportError::AlertBuild)));
    assert!(matches!(build_alert(TENANT, "r", &Triage::default(), -1), Err(ReportError::AlertBuild)));
    assert!(matches!(
        build_alert(TENANT, "r", &Triage::default(), i64::MAX),
        Err(ReportError::AlertBuild)
    ));
    Ok(())
}
