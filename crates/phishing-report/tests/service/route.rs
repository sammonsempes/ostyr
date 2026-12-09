use crate::support::{
    code_of, forward_mail, install_script, ok, options, plain_mail, post, report, rows_of, script_dir, send, site, tenant_key, Db, CHILD_BINARY,
    COLLECTOR, CREATED, FAR, FIFTH, FORBIDDEN, ID_CHARS, LATE, OK_STATUS, OTHER_SENDER, OTHER_TENANT, OTHER_TOKEN, PAYLOAD_TOO_LARGE, REPORTER_CAP,
    SECOND, SHORT_DEADLINE_MILLIS, SHORT_OUTPUT_BYTES, SMALL_CEILING, SMALL_MESSAGE, TENANT, TENANT_CAP, THIRD, TOKEN, TOO_MANY, TWO_ROWS,
    UNAUTHORIZED, UNPROCESSABLE, UNSUPPORTED,
};
use crate::types::TestResult;
use axum::body::Body;
use axum::http::Request;
use phishing_report::limits::Limits;
use std::sync::Arc;


#[tokio::test]
async fn a_valid_message_is_stored_once_and_a_retry_is_the_same_id() -> TestResult {
    let fixture = site(options())?;
    let mail = plain_mail(1, "alice@corp.test");
    let (first, body) = report(&fixture.router, TOKEN, &mail).await?;
    assert_eq!(first, CREATED);
    let id = body.pointer("/id").and_then(|value| value.as_str()).ok_or("no id")?.to_owned();
    assert_eq!(id.len(), ID_CHARS);
    let (second, again) = report(&fixture.router, TOKEN, &mail).await?;
    assert_eq!(second, OK_STATUS);
    assert_eq!(again.pointer("/id").and_then(|value| value.as_str()), Some(id.as_str()));
    let rows = rows_of(&fixture.db);
    assert_eq!(rows.len(), 1);
    let stored = rows.first().ok_or("no row")?;
    assert_eq!(stored.0, tenant_key(TENANT)?);
    assert!(!stored.3.contains("see http://evil.test/1\n"), "the record never holds the message body");
    Ok(())
}


#[tokio::test]
async fn the_same_bytes_from_another_tenant_are_another_record() -> TestResult {
    let shared = Arc::new(Db::default());
    let mut first = options();
    first.db = Arc::clone(&shared);
    let mut second = options();
    second.db = Arc::clone(&shared);
    second.tenant = OTHER_TENANT;
    let (first_site, second_site) = (site(first)?, site(second)?);
    let mail = plain_mail(SECOND, "alice@corp.test");
    let (_, one) = report(&first_site.router, TOKEN, &mail).await?;
    let (status, two) = report(&second_site.router, TOKEN, &mail).await?;
    assert_eq!(status, CREATED);
    assert_ne!(one.pointer("/id"), two.pointer("/id"));
    assert_eq!(rows_of(&shared).len(), TWO_ROWS);
    Ok(())
}


#[tokio::test]
async fn a_sender_outside_the_collectors_is_refused_and_stores_nothing() -> TestResult {
    let fixture = site(options())?;
    let (status, body) = report(&fixture.router, OTHER_TOKEN, &plain_mail(THIRD, "alice@corp.test")).await?;
    assert_eq!((status, code_of(&body).as_str()), (FORBIDDEN, "sender_not_allowed"));
    assert!(rows_of(&fixture.db).is_empty());
    assert_ne!(OTHER_SENDER, COLLECTOR);
    Ok(())
}


#[tokio::test]
async fn the_ceiling_and_the_media_type_are_enforced_before_the_handler() -> TestResult {
    let mut small = options();
    small.ceiling = SMALL_CEILING;
    let fixture = site(small)?;
    let response = send(&fixture.router, post(TOKEN, vec![b'a'; SMALL_CEILING + 1])?).await?;
    assert_eq!(response.status().as_u16(), PAYLOAD_TOO_LARGE);
    let wrong = Request::builder()
        .method("POST")
        .uri("/phishing/reports")
        .header("content-type", "text/plain")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from("x"))?;
    assert_eq!(send(&fixture.router, wrong).await?.status().as_u16(), UNSUPPORTED);
    let (status, _) = report(&fixture.router, "0".repeat(ID_CHARS).as_str(), b"x").await?;
    assert_eq!(status, UNAUTHORIZED);
    assert!(rows_of(&fixture.db).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_message_over_the_triage_limit_is_refused_alone() -> TestResult {
    let mut tight = options();
    tight.limits = Limits {
        message_bytes: SMALL_MESSAGE,
        ..Limits::default()
    };
    let fixture = site(tight)?;
    let (status, body) = report(&fixture.router, TOKEN, &[b'a'; SMALL_MESSAGE + 1]).await?;
    assert_eq!((status, code_of(&body).as_str()), (UNPROCESSABLE, "too_large"));
    let (next, _) = report(&fixture.router, TOKEN, b"From: a@b.test\n\nx\n").await?;
    assert_eq!(next, CREATED);
    Ok(())
}


#[tokio::test]
async fn the_unverified_bucket_fills_alone_and_a_verified_forward_still_stores() -> TestResult {
    let fixture = site(options())?;
    for number in 0..REPORTER_CAP {
        let (status, _) = report(&fixture.router, TOKEN, &plain_mail(number, &format!("x{number}@evil.test"))).await?;
        assert_eq!(status, CREATED);
    }
    let (status, body) = report(&fixture.router, TOKEN, &plain_mail(FAR, "x90@evil.test")).await?;
    assert_eq!((status, code_of(&body).as_str()), (TOO_MANY, "reporter_full"));
    let (verified, _) = report(&fixture.router, TOKEN, &forward_mail(1, "alice@corp.test")).await?;
    assert_eq!(verified, CREATED);
    let keys: Vec<String> = rows_of(&fixture.db).into_iter().map(|row| row.2).collect();
    assert!(keys.contains(&"alice@corp.test".to_owned()), "{keys:?}");
    assert!(keys.contains(&"unverified".to_owned()));
    Ok(())
}


#[tokio::test]
async fn a_full_tenant_refuses_a_new_record_but_answers_a_retry_and_spares_another_tenant() -> TestResult {
    let shared = Arc::new(Db::default());
    let mut first = options();
    first.db = Arc::clone(&shared);
    let mut second = options();
    second.db = Arc::clone(&shared);
    second.tenant = OTHER_TENANT;
    let (first_site, second_site) = (site(first)?, site(second)?);
    for number in 0..TENANT_CAP {
        let (status, _) = report(&first_site.router, TOKEN, &forward_mail(number, &format!("r{number}@corp.test"))).await?;
        assert_eq!(status, CREATED);
    }
    let (full, body) = report(&first_site.router, TOKEN, &forward_mail(LATE, "late@corp.test")).await?;
    assert_eq!((full, code_of(&body).as_str()), (TOO_MANY, "reports_full"));
    let (retry, _) = report(&first_site.router, TOKEN, &forward_mail(0, "r0@corp.test")).await?;
    assert_eq!(retry, OK_STATUS);
    let (other, _) = report(&second_site.router, TOKEN, &forward_mail(LATE, "late@corp.test")).await?;
    assert_eq!(other, CREATED);
    assert_eq!(rows_of(&shared).len(), TENANT_CAP + 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_child_refuses_that_message_and_the_next_is_stored() -> TestResult {
    let scripts = script_dir()?;
    let abort = install_script(scripts.path(), "abort", "#!/bin/sh\nkill -ABRT $$\n")?;
    let flood = install_script(scripts.path(), "flood", "#!/bin/sh\nexec yes\n")?;
    let sleeper = install_script(scripts.path(), "sleeper", "#!/bin/sh\nexec sleep 30\n")?;
    let short = Limits {
        child_deadline_millis: SHORT_DEADLINE_MILLIS,
        child_output_bytes: SHORT_OUTPUT_BYTES,
        ..Limits::default()
    };
    for program in [abort, flood, sleeper] {
        let mut broken = options();
        broken.program = Some(program);
        broken.limits = short.clone();
        let fixture = site(broken)?;
        let (status, body) = report(&fixture.router, TOKEN, &plain_mail(FIFTH, "a@corp.test")).await?;
        assert_eq!((status, code_of(&body).as_str()), (UNPROCESSABLE, "child_failed"));
        assert!(rows_of(&fixture.db).is_empty());
    }
    let healthy = site(options())?;
    let (status, _) = report(&healthy.router, TOKEN, &plain_mail(FIFTH, "a@corp.test")).await?;
    assert_eq!(status, CREATED);
    ok(!CHILD_BINARY.is_empty(), "child binary named")
}
