use crate::tls::{
    answer, certificate_user, cluster, edit_rules, kubeconfig, material, namespaces_answer, review_answer, review_of, rules_answer, seen_of, start,
    token_user, view_rules, Answer, Material, Seen, Stub, FOUND, NOT_FOUND, OK, TOKEN,
};
use crate::types::TestResult;
use crate::types::{Handler, Hold};
use cloud_posture::access::{
    body_fault, check_read_only, deny_probe, open_session, post_reply, tls_of, transport_kind, CheckLimits, REVIEW_PATH, RUN_MAX_BYTES,
    STAGE_NAMESPACES, STAGE_PROBE, STAGE_RULES,
};
use cloud_posture::credential::{client_pair_usable, credential_of, Auth, Credential, PROVIDER};
use cloud_posture::error::AccessFault;
use cloud_posture::model::CredentialFault;
use cloud_posture::model::TransportKind;
use k8s_rbac::error::RbacError;
use k8s_rbac::limits::{namespace_list_cap, MAX_ENTRIES};
use k8s_rbac::probe::PROBES;
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;
use rustls::RootCertStore;
use serde_json::json;
use std::error::Error;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};


const CONTEXT: &str = "default";


const HANG_GUARD: Duration = Duration::from_secs(60);


const STALL_DEADLINE: Duration = Duration::from_millis(400);


const LONG_AGO: Duration = Duration::from_secs(3_600);


const NAMESPACE_COUNT: usize = 2;


const REQUESTS_TO_FIRST_REFUSAL: usize = 3;


const SMALL_RUN: u64 = 250;


const OVERSTATED_LENGTH: usize = 100;


const TINY_RUN: u64 = 200;


const PROXY_VARIABLES: &[&str] = &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"];


const STAGES: &[&str] = &["/api/v1/namespaces", "selfsubjectrulesreviews", "selfsubjectaccessreviews"];


const SERVER_ERROR: u16 = 500;


const NO_CONTENT: u16 = 204;


struct Rig {
    material: Material,
    stub: Stub,
}


fn rig_with(require_client: bool, handler: Handler) -> Result<Rig, Box<dyn Error>> {
    let material = material(require_client)?;
    let stub = start(Arc::clone(&material.server), handler)?;
    Ok(Rig { material, stub })
}


fn rig(handler: Handler) -> Result<Rig, Box<dyn Error>> {
    rig_with(false, handler)
}


fn credential_for(rig: &Rig, user: &str) -> Result<Credential, Box<dyn Error>> {
    let text = kubeconfig(&format!("https://localhost:{}", rig.stub.port), &rig.material.ca_pem, user, CONTEXT);
    credential_of(text.as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}").into())
}


fn token_credential(rig: &Rig) -> Result<Credential, Box<dyn Error>> {
    credential_for(rig, &token_user())
}


fn refusal(rig: &Rig, limits: &CheckLimits) -> Result<AccessFault, Box<dyn Error>> {
    let credential = token_credential(rig)?;
    check_read_only(&credential, limits).err().ok_or_else(|| "the check passed".into())
}


fn paths(stub: &Stub) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(seen_of(stub)?.into_iter().map(|seen| seen.target).collect())
}


fn by_namespace(seen: &Seen, edit_in: &'static str) -> Answer {
    if seen.body.contains(edit_in) {
        rules_answer(&edit_rules())
    } else {
        rules_answer(&view_rules())
    }
}


#[test]
fn a_view_credential_passes_with_every_review_sent_by_body() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    check_read_only(&token_credential(&rig)?, &CheckLimits::default()).map_err(|fault| fault.to_string())?;
    let seen = seen_of(&rig.stub)?;
    assert_eq!(seen.len(), 1 + NAMESPACE_COUNT + PROBES.len());
    assert!(seen.iter().all(|request| request.authorization == format!("Bearer {TOKEN}")));
    assert!(seen
        .first()
        .is_some_and(|request| request.method == "GET" && request.target.starts_with("/api/v1/namespaces?limit=")));
    let namespaces = seen.iter().filter(|request| request.body.contains("SelfSubjectRulesReview")).count();
    assert_eq!(namespaces, NAMESPACE_COUNT);
    PROBES.iter().try_for_each(|probe| -> TestResult {
        let found = seen
            .iter()
            .filter_map(review_of)
            .any(|(verb, group, resource)| verb == probe.verb && group == probe.group && resource == probe.resource);
        assert!(found, "{probe:?}");
        Ok(())
    })
}


#[test]
fn a_credential_that_can_patch_is_refused_and_named() -> TestResult {
    let rig = rig(cluster(edit_rules()))?;
    let fault = refusal(&rig, &CheckLimits::default())?;
    assert!(
        matches!(&fault, AccessFault::Rbac { cause: RbacError::Writable { verb, .. }, .. } if verb == "patch"),
        "{fault}"
    );
    assert!(!format!("{fault} {fault:?}").contains(TOKEN));
    assert!(!paths(&rig.stub)?.iter().any(|path| path.contains("selfsubjectaccessreviews")));
    Ok(())
}


#[test]
fn every_namespace_is_reviewed_not_only_the_first() -> TestResult {
    let handler: Handler = Arc::new(|seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default", "kube-system"])
        } else {
            by_namespace(seen, "kube-system")
        }
    });
    let rig = rig(handler)?;
    let fault = refusal(&rig, &CheckLimits::default())?;
    assert!(matches!(
        fault,
        AccessFault::Rbac {
            cause: RbacError::Writable { .. },
            ..
        }
    ));
    assert_eq!(seen_of(&rig.stub)?.len(), REQUESTS_TO_FIRST_REFUSAL);
    Ok(())
}


#[test]
fn a_masters_credential_is_refused_by_each_probe_answered_by_body() -> TestResult {
    PROBES.iter().try_for_each(|denied| -> TestResult {
        let handler: Handler = Arc::new(move |seen: &Seen| {
            if seen.target.starts_with("/api/v1/namespaces") {
                namespaces_answer(&["default"])
            } else if seen.target.contains("selfsubjectrulesreviews") {
                rules_answer(&view_rules())
            } else {
                let allowed = review_of(seen)
                    .is_some_and(|(verb, group, resource)| verb == denied.verb && group == denied.group && resource == denied.resource);
                review_answer(allowed)
            }
        });
        let rig = rig(handler)?;
        let fault = refusal(&rig, &CheckLimits::default())?;
        assert!(
            matches!(&fault, AccessFault::Rbac { cause: RbacError::Writable { verb, resource, .. }, .. } if verb == denied.verb && resource == denied.resource),
            "{fault}"
        );
        Ok(())
    })
}


#[test]
fn a_right_granted_after_the_first_check_is_refused_at_the_next() -> TestResult {
    let granted = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&granted);
    let handler: Handler = Arc::new(move |seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default"])
        } else if seen.target.contains("selfsubjectrulesreviews") {
            rules_answer(&if flag.load(Ordering::SeqCst) { edit_rules() } else { view_rules() })
        } else {
            review_answer(false)
        }
    });
    let rig = rig(handler)?;
    let credential = token_credential(&rig)?;
    assert!(check_read_only(&credential, &CheckLimits::default()).is_ok());
    granted.store(true, Ordering::SeqCst);
    assert!(matches!(
        check_read_only(&credential, &CheckLimits::default()).err(),
        Some(AccessFault::Rbac {
            cause: RbacError::Writable { .. },
            ..
        })
    ));
    Ok(())
}


#[test]
fn a_client_certificate_is_presented_and_no_bearer_is_sent() -> TestResult {
    let rig = rig_with(true, cluster(view_rules()))?;
    let credential = credential_for(&rig, &certificate_user(&rig.material))?;
    check_read_only(&credential, &CheckLimits::default()).map_err(|fault| fault.to_string())?;
    assert!(seen_of(&rig.stub)?.iter().all(|request| request.authorization.is_empty()));
    let without = token_credential(&rig)?;
    assert!(matches!(
        check_read_only(&without, &CheckLimits::default()).err(),
        Some(AccessFault::Transport { .. })
    ));
    Ok(())
}


#[test]
fn a_server_not_signed_by_the_cluster_ca_is_refused() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    let text = kubeconfig(
        &format!("https://localhost:{}", rig.stub.port),
        &rig.material.other_ca_pem,
        &token_user(),
        CONTEXT,
    );
    let credential = credential_of(text.as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}"))?;
    let fault = check_read_only(&credential, &CheckLimits::default()).err().ok_or("passed")?;
    assert!(matches!(fault, AccessFault::Transport { kind: TransportKind::Tls }), "{fault}");
    assert!(seen_of(&rig.stub)?.is_empty());
    Ok(())
}


#[test]
fn a_redirect_is_never_followed() -> TestResult {
    let handler: Handler = Arc::new(|_: &Seen| Answer {
        status: FOUND,
        location: Some("https://other.example/api/v1/namespaces".to_owned()),
        body: Vec::new(),
        declared: None,
        hold: None,
    });
    let rig = rig(handler)?;
    let fault = refusal(&rig, &CheckLimits::default())?;
    assert!(matches!(fault, AccessFault::Status { status: FOUND }));
    assert_eq!(seen_of(&rig.stub)?.len(), 1);
    Ok(())
}


struct Child(std::process::Child);


impl Drop for Child {
    fn drop(&mut self) {
        let killed = self.0.kill();
        let reaped = self.0.wait();
        tracing::debug!(?killed, ?reaped, "the child test process was reaped");
    }
}


#[test]
fn the_check_runs_under_the_environment_it_is_given() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    assert!(check_read_only(&token_credential(&rig)?, &CheckLimits::default()).is_ok());
    Ok(())
}


#[test]
fn a_proxy_in_the_environment_is_never_used() -> TestResult {
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    let address = format!("http://{}", proxy.local_addr()?);
    let mut command = Command::new(std::env::current_exe()?);
    command.args([
        "--exact",
        "check::the_check_runs_under_the_environment_it_is_given",
        "--test-threads",
        "1",
    ]);
    PROXY_VARIABLES.iter().for_each(|name| {
        command.env(name, &address);
    });
    let mut child = Child(command.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
    let status = child.0.wait()?;
    assert!(status.success());
    assert_eq!(proxy.accept().err().map(|error| error.kind()), Some(std::io::ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn any_status_but_the_expected_is_a_refusal_with_its_number() -> TestResult {
    let statuses = [NOT_FOUND, SERVER_ERROR, NO_CONTENT];
    statuses.iter().copied().try_for_each(|status| -> TestResult {
        STAGES.iter().try_for_each(|marker| -> TestResult {
            let handler: Handler = Arc::new(move |seen: &Seen| {
                if seen.target.contains(marker) {
                    answer(status, "{\"status\":{\"allowed\":false}}".to_owned())
                } else {
                    cluster(view_rules())(seen)
                }
            });
            let rig = rig(handler)?;
            let fault = refusal(&rig, &CheckLimits::default())?;
            assert!(
                matches!(fault, AccessFault::Status { status: found } if found == status),
                "{marker} {status}"
            );
            Ok(())
        })
    })
}


#[test]
fn a_200_or_a_201_review_is_judged_and_an_unreadable_one_is_malformed() -> TestResult {
    let handler: Handler = Arc::new(|seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default"])
        } else if seen.target.contains("selfsubjectrulesreviews") {
            answer(
                OK,
                json!({"status": {"resourceRules": view_rules(), "nonResourceRules": [], "incomplete": false}}).to_string(),
            )
        } else {
            answer(OK, json!({"status": {"allowed": false}}).to_string())
        }
    });
    let passing = rig(handler)?;
    assert!(check_read_only(&token_credential(&passing)?, &CheckLimits::default()).is_ok());
    let unreadable: Handler = Arc::new(|seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default"])
        } else if seen.target.contains("selfsubjectrulesreviews") {
            rules_answer(&view_rules())
        } else {
            answer(OK, "{}".to_owned())
        }
    });
    let broken = rig(unreadable)?;
    let fault = refusal(&broken, &CheckLimits::default())?;
    assert!(matches!(
        fault,
        AccessFault::Rbac {
            cause: RbacError::Malformed { .. },
            ..
        }
    ));
    let incomplete: Handler = Arc::new(|seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default"])
        } else {
            answer(OK, json!({"status": {"incomplete": true}}).to_string())
        }
    });
    let partial = rig(incomplete)?;
    assert!(matches!(
        refusal(&partial, &CheckLimits::default())?,
        AccessFault::Rbac {
            cause: RbacError::Unverifiable { .. },
            ..
        }
    ));
    Ok(())
}


#[test]
fn a_namespace_list_that_cannot_be_judged_is_refused() -> TestResult {
    let lists = [
        namespaces_answer(&[]),
        namespaces_answer(&["default", "kube-system", "third"]),
        namespaces_answer(&["Bad_Name"]),
        answer(OK, "not json".to_owned()),
        answer(
            OK,
            json!({"metadata": {"continue": "abc"}, "items": [{"metadata": {"name": "a"}}]}).to_string(),
        ),
    ];
    let limits = CheckLimits {
        max_namespaces: NAMESPACE_COUNT,
        ..CheckLimits::default()
    };
    lists.iter().try_for_each(|list| -> TestResult {
        let (status, body) = (list.status, list.body.clone());
        let handler: Handler = Arc::new(move |_: &Seen| answer(status, String::from_utf8_lossy(&body).into_owned()));
        let rig = rig(handler)?;
        assert!(matches!(refusal(&rig, &limits)?, AccessFault::Rbac { .. }));
        assert_eq!(seen_of(&rig.stub)?.len(), 1);
        Ok(())
    })
}


#[test]
fn a_reply_over_its_cap_or_the_run_budget_is_refused() -> TestResult {
    let limits = CheckLimits {
        max_namespaces: 1,
        ..CheckLimits::default()
    };
    let cap = namespace_list_cap(1);
    let flood_length = usize::try_from(cap)? + 1;
    let flood: Handler = Arc::new(move |_: &Seen| answer(OK, "a".repeat(flood_length)));
    let rig_flood = rig(flood)?;
    assert!(matches!(refusal(&rig_flood, &limits)?, AccessFault::TooLarge { max } if max == cap));
    let tiny = CheckLimits {
        max_run_bytes: TINY_RUN,
        ..CheckLimits::default()
    };
    let big_length = usize::try_from(TINY_RUN)? + 1;
    let big: Handler = Arc::new(move |_: &Seen| answer(OK, "a".repeat(big_length)));
    let rig_big = rig(big)?;
    assert!(matches!(refusal(&rig_big, &tiny)?, AccessFault::RunTooLarge { max } if max == TINY_RUN));
    assert_eq!(CheckLimits::default().max_run_bytes, RUN_MAX_BYTES);
    assert_eq!(CheckLimits::default().max_namespaces, MAX_ENTRIES);
    Ok(())
}


#[test]
fn the_run_budget_is_shared_by_every_request_of_the_check() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    let spent = CheckLimits {
        max_run_bytes: SMALL_RUN,
        ..CheckLimits::default()
    };
    assert!(matches!(refusal(&rig, &spent)?, AccessFault::RunTooLarge { .. }));
    Ok(())
}


#[test]
fn a_stalled_server_ends_at_the_deadline_and_a_spent_one_sends_nothing() -> TestResult {
    let (release, receiver) = channel::<()>();
    let wait = Arc::new(Mutex::new(receiver));
    let handler: Handler = Arc::new(move |_: &Seen| {
        if let Ok(guard) = wait.lock() {
            let released = guard.recv_timeout(HANG_GUARD);
            tracing::debug!(?released, "the stalled handler left");
        }
        answer(OK, String::new())
    });
    let stalled = rig(handler)?;
    let limits = CheckLimits {
        deadline: STALL_DEADLINE,
        ..CheckLimits::default()
    };
    let fault = refusal(&stalled, &limits)?;
    release.send(())?;
    assert!(
        matches!(
            fault,
            AccessFault::Transport {
                kind: TransportKind::Timeout
            }
        ),
        "{fault}"
    );
    let idle = rig(cluster(view_rules()))?;
    let spent = CheckLimits {
        deadline: Duration::ZERO,
        ..CheckLimits::default()
    };
    assert!(matches!(refusal(&idle, &spent)?, AccessFault::Deadline));
    assert!(seen_of(&idle.stub)?.is_empty());
    Ok(())
}


#[test]
fn a_connection_that_is_cut_is_a_body_or_transport_fault_never_a_pass() -> TestResult {
    let handler: Handler = Arc::new(|_: &Seen| Answer {
        status: OK,
        location: None,
        body: b"{}".to_vec(),
        declared: Some(OVERSTATED_LENGTH),
        hold: None,
    });
    let rig = rig(handler)?;
    let fault = refusal(&rig, &CheckLimits::default())?;
    assert!(matches!(fault, AccessFault::Body { .. } | AccessFault::Transport { .. }), "{fault}");
    Ok(())
}


#[test]
fn the_transport_kind_is_total_and_carries_no_text() -> TestResult {
    use std::io::{Error as IoError, ErrorKind};
    assert_eq!(transport_kind(&ureq::Error::Timeout(ureq::Timeout::Global)), TransportKind::Timeout);
    assert_eq!(transport_kind(&ureq::Error::Tls("secret marker")), TransportKind::Tls);
    assert_eq!(
        transport_kind(&ureq::Error::Io(IoError::new(ErrorKind::InvalidData, "x"))),
        TransportKind::Tls
    );
    assert_eq!(
        transport_kind(&ureq::Error::Io(IoError::new(ErrorKind::ConnectionReset, "x"))),
        TransportKind::Io {
            kind: ErrorKind::ConnectionReset
        }
    );
    assert_eq!(transport_kind(&ureq::Error::HostNotFound), TransportKind::Connect);
    assert_eq!(transport_kind(&ureq::Error::ConnectionFailed), TransportKind::Connect);
    assert_eq!(transport_kind(&ureq::Error::BadUri("secret marker".to_owned())), TransportKind::Protocol);
    Ok(())
}


#[test]
fn a_post_past_the_deadline_or_to_an_untrusted_server_is_refused_before_any_answer() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    let mut expired = open_session(&token_credential(&rig)?, &CheckLimits::default());
    expired.started = Instant::now().checked_sub(LONG_AGO).ok_or("no past instant")?;
    assert!(matches!(
        post_reply(&mut expired, REVIEW_PATH, "{}", TINY_RUN),
        Err(AccessFault::Deadline)
    ));
    let probe = PROBES.first().ok_or("no probe")?;
    assert!(matches!(deny_probe(&mut expired, probe), Err(AccessFault::Deadline)));
    assert!(seen_of(&rig.stub)?.is_empty());
    let text = kubeconfig(
        &format!("https://localhost:{}", rig.stub.port),
        &rig.material.other_ca_pem,
        &token_user(),
        CONTEXT,
    );
    let untrusted = credential_of(text.as_bytes(), CONTEXT).map_err(|fault| format!("{fault:?}"))?;
    let mut session = open_session(&untrusted, &CheckLimits::default());
    assert!(matches!(
        post_reply(&mut session, REVIEW_PATH, "{}", TINY_RUN),
        Err(AccessFault::Transport { kind: TransportKind::Tls })
    ));
    assert!(matches!(deny_probe(&mut session, probe), Err(AccessFault::Transport { .. })));
    assert!(seen_of(&rig.stub)?.is_empty());
    Ok(())
}


#[test]
fn a_body_that_stalls_after_the_headers_is_the_named_timeout() -> TestResult {
    let (release, receiver) = channel::<()>();
    let hold: Hold = Arc::new(Mutex::new(receiver));
    let handler: Handler = Arc::new(move |_: &Seen| Answer {
        status: OK,
        location: None,
        body: b"{".to_vec(),
        declared: Some(OVERSTATED_LENGTH),
        hold: Some(Arc::clone(&hold)),
    });
    let stalled = rig(handler)?;
    let limits = CheckLimits {
        deadline: STALL_DEADLINE,
        ..CheckLimits::default()
    };
    let fault = refusal(&stalled, &limits)?;
    release.send(())?;
    assert!(
        matches!(
            fault,
            AccessFault::Transport {
                kind: TransportKind::Timeout
            }
        ),
        "{fault}"
    );
    Ok(())
}


#[test]
fn a_body_read_error_that_is_not_a_deadline_keeps_its_kind() -> TestResult {
    let fault = body_fault(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
    assert!(matches!(
        fault,
        AccessFault::Body {
            kind: std::io::ErrorKind::UnexpectedEof
        }
    ));
    Ok(())
}


#[test]
fn a_refusal_names_the_stage_that_judged_it() -> TestResult {
    let rules = refusal(&rig(cluster(edit_rules()))?, &CheckLimits::default())?;
    assert!(matches!(&rules, AccessFault::Rbac { stage: STAGE_RULES, .. }), "{rules}");
    assert!(rules.to_string().contains("(rules review)"), "{rules}");
    let handler: Handler = Arc::new(|seen: &Seen| {
        if seen.target.starts_with("/api/v1/namespaces") {
            namespaces_answer(&["default"])
        } else if seen.target.contains("selfsubjectrulesreviews") {
            rules_answer(&view_rules())
        } else {
            review_answer(true)
        }
    });
    let probe = refusal(&rig(handler)?, &CheckLimits::default())?;
    assert!(matches!(&probe, AccessFault::Rbac { stage: STAGE_PROBE, .. }), "{probe}");
    assert!(probe.to_string().contains("(probe)"), "{probe}");
    let listed = refusal(&rig(Arc::new(|_: &Seen| namespaces_answer(&[])))?, &CheckLimits::default())?;
    assert!(matches!(&listed, AccessFault::Rbac { stage: STAGE_NAMESPACES, .. }), "{listed}");
    Ok(())
}


#[test]
fn the_transport_and_the_pre_check_use_the_one_provider() -> TestResult {
    let rig = rig(cluster(view_rules()))?;
    let credential = credential_for(&rig, &certificate_user(&rig.material))?;
    let configured = tls_of(&credential);
    assert!(configured
        .unversioned_rustls_crypto_provider()
        .as_ref()
        .is_some_and(|provider| Arc::ptr_eq(provider, &PROVIDER)));
    let Auth::Certificate { chain, .. } = &credential.auth else {
        Err("not a certificate credential")?
    };
    let store = RootCertStore::empty();
    let key = || PrivateKeyDer::from_pem_slice(rig.material.client_key_pem.as_bytes());
    assert_eq!(client_pair_usable(&PROVIDER, &store, chain, key()?), Ok(()));
    let bare = Arc::new(CryptoProvider {
        cipher_suites: Vec::new(),
        ..default_provider()
    });
    assert_eq!(client_pair_usable(&bare, &store, chain, key()?), Err(CredentialFault::ClientPair));
    Ok(())
}
