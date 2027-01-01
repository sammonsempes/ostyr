use crate::credential::{Auth, Credential};
use crate::error::AccessFault;
use crate::model::TransportKind;
use k8s_rbac::limits::{namespace_list_cap, MAX_ENTRIES, REVIEW_MAX_BYTES};
use k8s_rbac::namespaces::judge_namespace_list;
use k8s_rbac::probe::{judge_probe_answer, probe_body, Probe, PROBES};
use k8s_rbac::review::rules_body;
use k8s_rbac::rules::judge_rules_status;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::http::Response;
use ureq::tls::{ClientCert, RootCerts, TlsConfig};
use ureq::{Agent, Body};
use zeroize::Zeroizing;


pub const REVIEW_PATH: &str = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";


pub const RULES_PATH: &str = "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews";


pub const NAMESPACES_PATH: &str = "/api/v1/namespaces";


pub const STAGE_NAMESPACES: &str = "namespace list";


pub const STAGE_RULES: &str = "rules review";


pub const STAGE_PROBE: &str = "probe";


pub const STATUS_OK: u16 = 200;


pub const STATUS_CREATED: u16 = 201;


pub const AUTHORIZATION: &str = "Authorization";


pub const BEARER_PREFIX: &str = "Bearer ";


pub const JSON_TYPE: &str = "application/json";


pub const CHECK_DEADLINE: Duration = Duration::from_secs(30);


pub const RUN_MAX_BYTES: u64 = 33_554_432;


/// The deadline and the byte budget of one check, and how many namespaces it reviews.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckLimits {
    pub deadline: Duration,
    pub max_run_bytes: u64,
    pub max_namespaces: usize,
}


impl Default for CheckLimits {
    fn default() -> Self {
        Self {
            deadline: CHECK_DEADLINE,
            max_run_bytes: RUN_MAX_BYTES,
            max_namespaces: MAX_ENTRIES,
        }
    }
}


/// One check: the agent, the bearer header value (none for a client certificate), the deadline and the bytes still readable. No `Debug`: the header is the token.
pub struct Session {
    pub agent: Agent,
    pub api_url: String,
    pub bearer: Option<Zeroizing<String>>,
    pub started: Instant,
    pub timeout: Duration,
    pub bytes_left: u64,
}


/// The status and, for a 2xx answer only, the body; any other body is never read.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}


/// The cluster CA is the only root; a client certificate is presented when the credential has one.
pub fn tls_of(credential: &Credential) -> TlsConfig {
    let builder = TlsConfig::builder()
        .root_certs(RootCerts::Specific(Arc::new(credential.roots.clone())))
        .unversioned_rustls_crypto_provider(Arc::clone(&credential.provider));
    match &credential.auth {
        Auth::Token(_) => builder.build(),
        Auth::Certificate { chain, key } => builder.client_cert(Some(ClientCert::new_with_certs(chain, key.to_owned()))).build(),
    }
}


/// No redirect, no environment proxy, https only, no status turned into an error.
pub fn new_agent(credential: &Credential) -> Agent {
    let config = Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(true)
        .proxy(None)
        .tls_config(tls_of(credential))
        .build();
    Agent::new_with_config(config)
}


pub fn bearer_of(credential: &Credential) -> Option<Zeroizing<String>> {
    match &credential.auth {
        Auth::Token(token) => Some(Zeroizing::new(format!("{BEARER_PREFIX}{}", token.as_str()))),
        Auth::Certificate { .. } => None,
    }
}


pub fn open_session(credential: &Credential, limits: &CheckLimits) -> Session {
    Session {
        agent: new_agent(credential),
        api_url: credential.server.clone(),
        bearer: bearer_of(credential),
        started: Instant::now(),
        timeout: limits.deadline,
        bytes_left: limits.max_run_bytes,
    }
}


/// A certificate refusal is a ureq `Io` of kind `InvalidData`.
pub fn transport_kind(error: &ureq::Error) -> TransportKind {
    match error {
        ureq::Error::Timeout(_) => TransportKind::Timeout,
        ureq::Error::Tls(_) => TransportKind::Tls,
        ureq::Error::Io(source) if source.kind() == std::io::ErrorKind::InvalidData => TransportKind::Tls,
        ureq::Error::Io(source) => TransportKind::Io { kind: source.kind() },
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => TransportKind::Connect,
        _ => TransportKind::Protocol,
    }
}


/// Each request gets the time left; a spent deadline sends nothing.
pub fn time_left(session: &Session) -> Result<Duration, AccessFault> {
    let left = session.timeout.saturating_sub(session.started.elapsed());
    if left.is_zero() {
        Err(AccessFault::Deadline)
    } else {
        Ok(left)
    }
}


/// A deadline hit while reading the body is the named timeout; any other read error keeps its kind only.
pub fn body_fault(source: std::io::Error) -> AccessFault {
    let kind = source.kind();
    match ureq::Error::from(source) {
        ureq::Error::Timeout(_) => AccessFault::Transport {
            kind: TransportKind::Timeout,
        },
        _ => AccessFault::Body { kind },
    }
}


/// A 2xx body is read through `take(min(cap, bytes_left) + 1)`: over `cap` is `TooLarge`, over the run budget is `RunTooLarge`.
pub fn read_reply(session: &mut Session, response: Response<Body>, cap: u64) -> Result<Reply, AccessFault> {
    let status = response.status();
    if status.is_success() {
        let allowed = cap.min(session.bytes_left);
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(allowed.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(body_fault)?;
        let length = body.len() as u64;
        if length > allowed && session.bytes_left < cap {
            Err(AccessFault::RunTooLarge { max: session.bytes_left })?;
        }
        if length > allowed {
            Err(AccessFault::TooLarge { max: cap })?;
        }
        session.bytes_left -= length;
        Ok(Reply {
            status: status.as_u16(),
            body,
        })
    } else {
        Ok(Reply {
            status: status.as_u16(),
            body: Vec::new(),
        })
    }
}


pub fn get_reply(session: &mut Session, path: &str, query: &[(&str, &str)], cap: u64) -> Result<Reply, AccessFault> {
    let left = time_left(session)?;
    let url = format!("{}{path}", session.api_url);
    let queried = query
        .iter()
        .fold(session.agent.get(&url), |builder, (name, value)| builder.query(*name, *value));
    let response = session
        .bearer
        .iter()
        .fold(queried, |builder, bearer| builder.header(AUTHORIZATION, bearer.as_str()))
        .config()
        .timeout_global(Some(left))
        .build()
        .call()
        .map_err(|error| AccessFault::Transport {
            kind: transport_kind(&error),
        })?;
    read_reply(session, response, cap)
}


pub fn post_reply(session: &mut Session, path: &str, body: &str, cap: u64) -> Result<Reply, AccessFault> {
    let left = time_left(session)?;
    let url = format!("{}{path}", session.api_url);
    let posted = session.agent.post(&url).header("Content-Type", JSON_TYPE);
    let response = session
        .bearer
        .iter()
        .fold(posted, |builder, bearer| builder.header(AUTHORIZATION, bearer.as_str()))
        .config()
        .timeout_global(Some(left))
        .build()
        .send(body)
        .map_err(|error| AccessFault::Transport {
            kind: transport_kind(&error),
        })?;
    read_reply(session, response, cap)
}


/// Namespace names from one list request of `limit=max`, read under `namespace_list_cap(max)` and judged by `k8s-rbac`; only a 200 reaches the judge.
pub fn namespaces_of(session: &mut Session, max: usize) -> Result<Vec<String>, AccessFault> {
    let limit = max.to_string();
    let reply = get_reply(session, NAMESPACES_PATH, &[("limit", limit.as_str())], namespace_list_cap(max))?;
    if reply.status == STATUS_OK {
        judge_namespace_list(&reply.body, max).map_err(|cause| AccessFault::Rbac {
            stage: STAGE_NAMESPACES,
            cause,
        })
    } else {
        Err(AccessFault::Status { status: reply.status })
    }
}


/// The rules review of one namespace; only a 200 or 201 reaches the judge.
pub fn review_rules(session: &mut Session, namespace: &str) -> Result<(), AccessFault> {
    let reply = post_reply(session, RULES_PATH, &rules_body(namespace), REVIEW_MAX_BYTES)?;
    match reply.status {
        STATUS_OK | STATUS_CREATED => judge_rules_status(namespace, &reply.body).map_err(|cause| AccessFault::Rbac { stage: STAGE_RULES, cause }),
        status => Err(AccessFault::Status { status }),
    }
}


/// One deny-probe: `allowed: true` refuses the credential.
pub fn deny_probe(session: &mut Session, probe: &Probe) -> Result<(), AccessFault> {
    let reply = post_reply(session, REVIEW_PATH, &probe_body(probe), REVIEW_MAX_BYTES)?;
    match reply.status {
        STATUS_OK | STATUS_CREATED => judge_probe_answer(probe, &reply.body).map_err(|cause| AccessFault::Rbac { stage: STAGE_PROBE, cause }),
        status => Err(AccessFault::Status { status }),
    }
}


/// The rules of every namespace, then the three deny-probes (a `system:masters` subject passes any rules review); run before every Prowler spawn, never cached.
pub fn check_read_only(credential: &Credential, limits: &CheckLimits) -> Result<(), AccessFault> {
    let mut session = open_session(credential, limits);
    let namespaces = namespaces_of(&mut session, limits.max_namespaces)?;
    namespaces.iter().try_for_each(|namespace| review_rules(&mut session, namespace))?;
    PROBES.iter().try_for_each(|probe| deny_probe(&mut session, probe))
}
