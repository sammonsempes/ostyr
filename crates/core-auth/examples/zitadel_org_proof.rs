//! Live proof driver: one Zitadel login (session API, code exchange) settled by `settle_identity` with an organisation id and `mfa_amr`.

use core_audit::log::genesis_log;
use core_auth::error::AuthError;
use core_auth::oidc::{begin_login, complete_login, http_call, new_agent, parse_oidc_config, Callback, KeyRefreshGate, OidcContext};
use core_auth::password::verify_password;
use core_auth::random::os_random;
use core_auth::rbac::builtin_catalog;
use core_auth::service::{Context, State};
use core_auth::types::{CompromisedSet, PendingMap};
use core_config::secret::SecretRef;
use openidconnect::http::{Request, Uri};
use openidconnect::url::Url;
use openidconnect::HttpRequest;
use secrecy::{SecretSlice, SecretString};
use serde_json::{json, Value};
use std::env;
use std::error::Error;
use std::fs::File;
use std::io::{self, stdout, Write};
use time::OffsetDateTime;


const EXTERNAL_HOST: &str = "zitadel.lab:8443";


const SOURCE: &str = "198.51.100.7";


const KEY_LENGTH: usize = 32;


const KEY_FILL: u8 = 1;


const HTTP_OK_FIRST: u16 = 200;


const HTTP_OK_LAST: u16 = 299;


const SESSION_LIFETIME: &str = "60s";


fn variable(name: &str) -> Result<String, Box<dyn Error>> {
    Ok(env::var(name)?)
}


fn rewrite(request: HttpRequest, backend: &str) -> Result<HttpRequest, io::Error> {
    let path = request.uri().path_and_query().map_or("/", |parts| parts.as_str()).to_owned();
    let target: Uri = format!("http://{backend}{path}").parse().map_err(io::Error::other)?;
    let (parts, body) = request.into_parts();
    let builder = parts
        .headers
        .iter()
        .fold(Request::builder().method(parts.method.clone()).uri(target), |built, (name, value)| {
            built.header(name, value)
        });
    builder
        .header("host", EXTERNAL_HOST)
        .header("x-forwarded-proto", "https")
        .body(body)
        .map_err(io::Error::other)
}


fn zitadel_call(
    agent: &ureq::Agent,
    backend: &str,
    (method, path): (&str, &str),
    (token, body): (Option<&str>, Option<&Value>),
) -> Result<(u16, Option<String>, Value), Box<dyn Error>> {
    let mut call = agent
        .request(method, &format!("http://{backend}{path}"))
        .set("Host", EXTERNAL_HOST)
        .set("x-forwarded-proto", "https");
    if let Some(bearer) = token {
        call = call.set("Authorization", &format!("Bearer {bearer}"));
    }
    let answer = match body {
        Some(payload) => call.set("Content-Type", "application/json").send_string(&payload.to_string()),
        None => call.call(),
    };
    let response = match answer {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(error) => Err(error)?,
    };
    let status = response.status();
    let location = response.header("location").map(str::to_owned);
    let text = response.into_string()?;
    Ok((status, location, serde_json::from_str(&text).unwrap_or(Value::Null)))
}


fn field(value: &Value, name: &str) -> Result<String, Box<dyn Error>> {
    Ok(value.get(name).and_then(Value::as_str).ok_or(format!("missing {name}"))?.to_owned())
}


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [backend, organisation, project, client_id, with_totp] = arguments.as_slice() else {
        Err("usage: zitadel_org_proof <backend host:port> <organisation id> <project id> <client id> <totp yes|no>")?
    };
    let login_token = variable("LOGIN_PAT")?;
    let secret = variable("CLIENT_SECRET")?;
    let org_scope = if env::var("NO_ORG_SCOPE").is_ok() {
        String::new()
    } else {
        format!(", 'urn:zitadel:iam:org:id:{organisation}'")
    };
    let text = format!(
        "issuer: https://{EXTERNAL_HOST}\nclient_id: '{client_id}'\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/callback\n\
         groups_claim: urn:zitadel:iam:org:project:roles\nscopes: [openid, urn:zitadel:iam:org:project:roles, urn:zitadel:iam:user:resourceowner\
         {org_scope}]\nadditional_audiences: ['{project}']\nrole_map:\n  soc-admins: [administrator]\n  soc-analysts: [analyst]\n\
         mfa_amr: [pwd, otp]\norganisation_id: '{organisation}'\n"
    );
    let catalog = builtin_catalog();
    let config = parse_oidc_config(&text, "oidc.yaml", &catalog)?;
    let agent = new_agent();
    let http = |request: HttpRequest| rewrite(request, backend).and_then(|rewritten| http_call(&agent, rewritten));
    let resolve = |_: &SecretRef| Ok::<SecretString, io::Error>(SecretString::from(secret.clone()));
    let refresh = KeyRefreshGate::default();
    let oidc = OidcContext {
        config: &config,
        http: &http,
        resolve: &resolve,
        refresh: &refresh,
    };
    let audit_path = variable("AUDIT_FILE")?;
    let audit = genesis_log(File::create(&audit_path)?);
    let store_key = SecretSlice::from(vec![KEY_FILL; KEY_LENGTH]);
    let compromised = CompromisedSet::new();
    let context = Context {
        audit: &audit,
        random: os_random,
        verify: &verify_password,
        key: &store_key,
        compromised: &compromised,
        catalog: &catalog,
        tenant: "tenant-a",
        request_id: "proof",
    };
    let now = OffsetDateTime::now_utc();
    let mut pending = PendingMap::new();
    let authorize = Url::parse(&begin_login(&context, &oidc, &mut pending, now, SOURCE)?)?;
    let query = authorize.query().ok_or("no authorize query")?;
    let (status, location, _) = zitadel_call(&agent, backend, ("GET", &format!("/oauth/v2/authorize?{query}")), (None, None))?;
    let request_id = location
        .as_deref()
        .and_then(|target| target.rsplit("authRequest=").next())
        .ok_or(format!("authorize {status} without a login redirect"))?
        .to_owned();
    let user_checks = json!({"user": {"loginName": variable("PROOF_LOGIN")?}, "password": {"password": variable("PROOF_PASSWORD")?}});
    let checks = if with_totp == "yes" {
        let mut full = user_checks.as_object().cloned().ok_or("checks")?;
        full.insert("totp".to_owned(), json!({"code": variable("PROOF_CODE")?}));
        Value::Object(full)
    } else {
        user_checks
    };
    let (session_status, _, session) = zitadel_call(
        &agent,
        backend,
        ("POST", "/v2/sessions"),
        (Some(&login_token), Some(&json!({"checks": checks, "lifetime": SESSION_LIFETIME}))),
    )?;
    let mut out = stdout();
    if !(HTTP_OK_FIRST..=HTTP_OK_LAST).contains(&session_status) {
        writeln!(out, "session_status={session_status} body={session}")?;
        Err("session refused")?
    }
    let attach = json!({"session": {"sessionId": field(&session, "sessionId")?, "sessionToken": field(&session, "sessionToken")?}});
    let (callback_status, _, callback) = zitadel_call(
        &agent,
        backend,
        ("POST", &format!("/v2/oidc/auth_requests/{request_id}")),
        (Some(&login_token), Some(&attach)),
    )?;
    let target = Url::parse(&field(&callback, "callbackUrl").map_err(|error| format!("callback {callback_status}: {error} {callback}"))?)?;
    let pair = |name: &str| {
        target
            .query_pairs()
            .find(|(pair_name, _)| pair_name == name)
            .map(|(_, value)| value.into_owned())
    };
    let received = Callback {
        state: pair("state").ok_or("no state")?,
        code: SecretString::from(pair("code").ok_or("no code")?),
        source: SOURCE.to_owned(),
    };
    let mut state = State::default();
    let outcome = complete_login(&mut state, &mut pending, &context, &oidc, OffsetDateTime::now_utc(), &received);
    let verdict = match &outcome {
        Ok(_) => "granted".to_owned(),
        Err(AuthError::InvalidCredentials) => "invalid_credentials".to_owned(),
        Err(error) => format!("error {error}"),
    };
    let records = std::fs::read_to_string(&audit_path)?;
    writeln!(out, "outcome={verdict} sessions={}", state.sessions.len())?;
    writeln!(out, "{records}")?;
    Ok(())
}
