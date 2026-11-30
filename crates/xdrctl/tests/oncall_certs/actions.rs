use crate::support::{invoke, offline_args, Outcome, TestError, TestResult};
use crate::{
    store_alerts_session, FAILURE, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_OK, STATUS_TOO_MANY, STATUS_UNAUTHORIZED, SUCCESS, USAGE_FAILURE,
};
use std::cell::RefCell;
use std::io::ErrorKind;
use std::path::Path;
use tempfile::tempdir;
use xdrctl::error::{ClientError, TransportKind};
use xdrctl::model::{HttpReply, HttpRequest};


const STATUS_CONFLICT: u16 = 409;


const STATUS_UNPROCESSABLE: u16 = 422;


const STATUS_SERVER: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_SERVER_LAST: u16 = 599;


const STATUS_FOUND: u16 = 302;


const STATUS_SEE_OTHER: u16 = 303;


const STATUS_REDIRECT_LAST: u16 = 399;


const STATUS_BELOW_REDIRECT: u16 = 299;


const APPLIED: &str = "ExitCode(unix_exit_status(3))";


const STATUS_TOO_LARGE: u16 = 413;


const STATUS_BAD_REQUEST: u16 = 400;


const ALERT: &str = "{\"id\":5,\"fingerprint\":\"disk full\",\"state\":\"acknowledged\",\"level\":2,\"occurrences\":3,\
\"opened_at\":\"2026-11-01T00:00:00Z\",\"acknowledged_at\":\"2026-11-02T00:00:00Z\",\"resolved_at\":null}";


const OTHER_ALERT: &str = "{\"id\":6,\"fingerprint\":\"disk full\",\"state\":\"acknowledged\",\"level\":2,\"occurrences\":3,\
\"opened_at\":\"2026-11-01T00:00:00Z\",\"acknowledged_at\":\"2026-11-02T00:00:00Z\",\"resolved_at\":null}";


const HOSTILE_ALERT: &str = "{\"id\":5,\"fingerprint\":\"a\\u001b[2J\\u3164b\",\"state\":\"x\\u001b\",\"level\":2,\"occurrences\":3,\
\"opened_at\":\"t\",\"acknowledged_at\":null,\"resolved_at\":null}";


const ERROR_BODY: &str = "{\"error\":{\"code\":\"c\\u001b\",\"message\":\"m\"}}";


const NO_REQUESTS: usize = 0;


const UNKNOWN: &str = "error: outcome unknown, read the alert\n";


const HTML_BODY: &str = "<html>bad gateway</html>";


const STATUS_NO_CONTENT: u16 = 204;


const STATUS_BAD_GATEWAY: u16 = 502;


const STATUS_GATEWAY_TIMEOUT: u16 = 504;


const LONG_DIGITS: &str = "12345678901234567890";


#[derive(Clone, Copy)]
enum Answer {
    Reply(u16, &'static str),
    Dropped(TransportKind),
}


fn run_action(words: &[&str], answer: Answer) -> Result<(Outcome, Vec<String>), TestError> {
    let dir = tempdir()?;
    store_alerts_session(dir.path())?;
    let seen = RefCell::new(Vec::new());
    let send = |_: Option<&Path>, request: &HttpRequest| {
        seen.borrow_mut()
            .push(format!("{:?} {} {:?} {}", request.method, request.url, request.token, request.body));
        match answer {
            Answer::Reply(status, body) => Ok(HttpReply {
                status,
                body: body.to_owned(),
            }),
            Answer::Dropped(kind) => Err(ClientError::Transport(kind)),
        }
    };
    let outcome = invoke(&offline_args(dir.path(), words), "", &send)?;
    let urls = seen.borrow().clone();
    Ok((outcome, urls))
}


#[test]
fn acknowledge_and_resolve_post_one_empty_object_and_show_the_alert() -> TestResult {
    let (acked, urls) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_OK, ALERT))?;
    assert_eq!(acked.code, SUCCESS);
    assert!(acked.out.contains("id: 5\nfingerprint: disk full\nstate: acknowledged\n"));
    assert_eq!(urls, vec!["Post https://example.test/oncall/alerts/5/acknowledge Some(\"tok\") {}"]);
    let (resolved, urls_resolve) = run_action(&["oncall", "resolve", "5"], Answer::Reply(STATUS_OK, ALERT))?;
    assert_eq!(resolved.code, SUCCESS);
    assert_eq!(urls_resolve, vec!["Post https://example.test/oncall/alerts/5/resolve Some(\"tok\") {}"]);
    let (json_out, _) = run_action(&["--output", "json", "oncall", "resolve", "5"], Answer::Reply(STATUS_OK, ALERT))?;
    assert!(json_out.out.contains("\"state\":\"acknowledged\""));
    Ok(())
}


#[test]
fn refusals_have_fixed_messages_and_one_request() -> TestResult {
    let cases = [
        (STATUS_UNAUTHORIZED, "error: the session is not valid: run `xdrctl login`\n"),
        (
            STATUS_FORBIDDEN,
            "error: permission denied: the account lacks the permission for this request\n",
        ),
        (STATUS_NOT_FOUND, "error: not found\n"),
        (STATUS_CONFLICT, "error: the alert changed or cannot take this action\n"),
        (STATUS_TOO_LARGE, "error: the request was refused as too large\n"),
        (STATUS_TOO_MANY, "error: too many requests: retry later\n"),
    ];
    cases.iter().try_for_each(|(status, message)| -> TestResult {
        let (outcome, urls) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(*status, ERROR_BODY))?;
        assert_eq!(outcome.code, FAILURE);
        assert_eq!(outcome.err, *message);
        assert_eq!(urls.len(), 1);
        Ok(())
    })?;
    let (bad, urls) = run_action(&["oncall", "resolve", "5"], Answer::Reply(STATUS_BAD_REQUEST, ERROR_BODY))?;
    assert_eq!(bad.code, FAILURE);
    assert!(bad.err.contains("(400)"));
    assert!(!bad.err.contains('\u{1b}'));
    assert_eq!(urls.len(), 1);
    Ok(())
}


#[test]
fn a_dropped_connection_after_the_request_is_unknown_and_never_retried() -> TestResult {
    let kinds = [
        TransportKind::Io {
            kind: ErrorKind::ConnectionReset,
        },
        TransportKind::Timeout,
        TransportKind::Protocol,
        TransportKind::BodyTooLarge,
    ];
    kinds.iter().try_for_each(|kind| -> TestResult {
        let (outcome, urls) = run_action(&["oncall", "resolve", "5"], Answer::Dropped(*kind))?;
        assert_eq!(outcome.code, FAILURE);
        assert_eq!(outcome.err, "error: outcome unknown, read the alert\n");
        assert_eq!(urls.len(), 1);
        Ok(())
    })?;
    let (outcome, urls) = run_action(&["oncall", "resolve", "5"], Answer::Dropped(TransportKind::Connect))?;
    assert_eq!(outcome.code, FAILURE);
    assert!(outcome.err.contains("transport failed"));
    assert_eq!(urls.len(), 1);
    Ok(())
}


#[test]
fn a_tls_class_failure_after_the_request_is_unknown() -> TestResult {
    let (outcome, urls) = run_action(&["oncall", "resolve", "5"], Answer::Dropped(TransportKind::Tls))?;
    assert_eq!(outcome.code, FAILURE);
    assert_eq!(outcome.err, "error: outcome unknown, read the alert\n");
    assert_eq!(urls.len(), 1);
    Ok(())
}


#[test]
fn a_422_after_the_commit_is_applied_with_its_own_exit_code() -> TestResult {
    let (outcome, urls) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_UNPROCESSABLE, ERROR_BODY))?;
    assert_eq!(outcome.code, APPLIED);
    assert_eq!(outcome.err, "error: applied, but the alert cannot be displayed\n");
    assert!(outcome.out.is_empty());
    assert_eq!(urls.len(), 1);
    Ok(())
}


#[test]
fn a_5xx_or_a_redirect_on_a_write_is_unknown() -> TestResult {
    [
        STATUS_SERVER,
        STATUS_UNAVAILABLE,
        STATUS_SERVER_LAST,
        STATUS_FOUND,
        STATUS_SEE_OTHER,
        STATUS_REDIRECT_LAST,
    ]
    .iter()
    .try_for_each(|status| -> TestResult {
        let (outcome, urls) = run_action(&["oncall", "resolve", "5"], Answer::Reply(*status, ERROR_BODY))?;
        assert_eq!(outcome.code, FAILURE, "{status}");
        assert_eq!(outcome.err, "error: outcome unknown, read the alert\n", "{status}");
        assert_eq!(urls.len(), 1);
        Ok(())
    })?;
    let (edge, _) = run_action(&["oncall", "resolve", "5"], Answer::Reply(STATUS_BAD_REQUEST, ERROR_BODY))?;
    assert!(edge.err.contains("(400)"));
    let (edge_low, _) = run_action(&["oncall", "resolve", "5"], Answer::Reply(STATUS_BELOW_REDIRECT, ERROR_BODY))?;
    assert_eq!(edge_low.code, FAILURE);
    Ok(())
}


#[test]
fn bad_ids_are_refused_before_any_request() -> TestResult {
    let ids = ["-1", "1;2", LONG_DIGITS, "", "1/resolve", "1?x=1", " 1", "+1"];
    ids.iter().try_for_each(|id| -> TestResult {
        ["acknowledge", "resolve"].iter().try_for_each(|action| -> TestResult {
            let (outcome, urls) = run_action(&["oncall", action, id], Answer::Reply(STATUS_OK, ALERT))?;
            assert!(outcome.code == FAILURE || outcome.code == USAGE_FAILURE, "{id:?}");
            assert!(urls.is_empty(), "{id:?}");
            Ok(())
        })
    })
}


#[test]
fn a_reply_for_another_alert_is_a_bad_reply_not_a_success() -> TestResult {
    let (outcome, urls) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_OK, OTHER_ALERT))?;
    assert_eq!(outcome.code, FAILURE);
    assert_eq!(outcome.err, UNKNOWN);
    assert!(outcome.out.is_empty());
    assert_eq!(urls.len(), 1);
    let (garbage, _) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_OK, "not json"))?;
    assert_eq!(garbage.err, UNKNOWN);
    let (shape, _) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_OK, "{}"))?;
    assert_eq!(shape.err, UNKNOWN);
    let (empty, _) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_NO_CONTENT, ""))?;
    assert_eq!(empty.code, FAILURE);
    assert_eq!(empty.err, UNKNOWN);
    Ok(())
}


#[test]
fn the_status_class_decides_whatever_the_body() -> TestResult {
    let bodies = ["", HTML_BODY, "{"];
    let table = [
        (STATUS_FOUND, UNKNOWN, FAILURE),
        (STATUS_SEE_OTHER, UNKNOWN, FAILURE),
        (STATUS_SERVER, UNKNOWN, FAILURE),
        (STATUS_BAD_GATEWAY, UNKNOWN, FAILURE),
        (STATUS_GATEWAY_TIMEOUT, UNKNOWN, FAILURE),
        (STATUS_UNPROCESSABLE, "error: applied, but the alert cannot be displayed\n", APPLIED),
        (STATUS_CONFLICT, "error: the alert changed or cannot take this action\n", FAILURE),
        (STATUS_NOT_FOUND, "error: not found\n", FAILURE),
        (STATUS_UNAUTHORIZED, "error: the session is not valid: run `xdrctl login`\n", FAILURE),
        (STATUS_TOO_MANY, "error: too many requests: retry later\n", FAILURE),
    ];
    table.iter().try_for_each(|(status, message, code)| -> TestResult {
        bodies.iter().try_for_each(|body| -> TestResult {
            let (outcome, urls) = run_action(&["oncall", "resolve", "5"], Answer::Reply(*status, body))?;
            assert_eq!(outcome.err, *message, "{status} {body:?}");
            assert_eq!(outcome.code, *code, "{status} {body:?}");
            assert!(outcome.out.is_empty());
            assert_eq!(urls.len(), 1);
            Ok(())
        })
    })?;
    let (html_400, _) = run_action(&["oncall", "resolve", "5"], Answer::Reply(STATUS_BAD_REQUEST, HTML_BODY))?;
    assert_eq!(html_400.err, "error: unexpected reply from the server (status 400)\n");
    Ok(())
}


#[test]
fn hostile_reply_text_is_escaped() -> TestResult {
    let (outcome, _) = run_action(&["oncall", "acknowledge", "5"], Answer::Reply(STATUS_OK, HOSTILE_ALERT))?;
    assert_eq!(outcome.code, SUCCESS);
    assert!(!outcome.out.contains('\u{1b}'));
    assert!(!outcome.out.contains('\u{3164}'));
    assert!(outcome.out.contains("\\u{1b}"));
    Ok(())
}


#[test]
fn a_logged_out_call_sends_nothing() -> TestResult {
    let dir = tempdir()?;
    let seen = RefCell::new(NO_REQUESTS);
    let send = |_: Option<&Path>, _: &HttpRequest| {
        *seen.borrow_mut() += 1;
        Ok(HttpReply {
            status: STATUS_OK,
            body: ALERT.to_owned(),
        })
    };
    let outcome = invoke(&offline_args(dir.path(), &["oncall", "acknowledge", "5"]), "", &send)?;
    assert_eq!(outcome.code, FAILURE);
    assert_eq!(outcome.err, "error: not logged in: run `xdrctl login`\n");
    assert_eq!(*seen.borrow(), NO_REQUESTS);
    Ok(())
}
