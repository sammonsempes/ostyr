//! Live proof driver (T1127A): passkey logins through the Zitadel session API, signed by a helper script that holds a software authenticator.

use core_api::model::OidcFiles;
use core_api::oidc::{fetch, load_oidc, oidc_context};
use core_api::zitadel_login::{delete_counted, open_auth_request, require_success, send, Call, ZitadelError, ZitadelRuntime, SESSION_READ_LIMITS};
use core_api::zitadel_passkey::{parse_assertion, passkey_login, set_passkey_assertion, start_passkey_session, PasskeyAssertion, PasskeyChallenge};
use core_auth::oidc::take_pending;
use core_auth::random::os_random;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use openidconnect::http::Method;
use secrecy::SecretString;
use serde_json::Value;
use std::env;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::PathBuf;
use std::process::Command;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


const SOURCE: &str = "198.51.100.7";


const USER: &str = "admin";


const FLAGS_GOOD: &str = "5";


const FLAGS_NO_UV: &str = "1";


const FOREIGN_ORIGIN: &str = "https://evil.example";


struct Proof<'a> {
    provider: &'a ZitadelRuntime,
    signer: &'a str,
    state: &'a str,
    origin: &'a str,
}


fn sign(proof: &Proof, challenge: &str, origin: &str, flags: &str) -> Result<(String, PasskeyAssertion), Box<dyn Error>> {
    let output = Command::new("python3")
        .args([proof.signer, proof.state, challenge, origin, flags])
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    let parsed = parse_assertion(text.trim().as_bytes()).map_err(|error| format!("signer output refused: {error}"))?;
    Ok((text, parsed))
}


fn token(proof: &Proof) -> Result<SecretString, Box<dyn Error>> {
    Ok((proof.provider.token)()?)
}


fn fresh(proof: &Proof, user: &str) -> Result<PasskeyChallenge, ZitadelError> {
    let login_token = (proof.provider.token)()?;
    start_passkey_session(proof.provider, &login_token, user)
}


fn say(name: &str, text: &str) -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "scenario={name} {text}")?;
    Ok(())
}


fn text_of<Okay>(result: &Result<Okay, ZitadelError>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("err={error:?}"),
    }
}


fn expiry_after(proof: &Proof, session_id: &str, login_token: &SecretString) -> Result<i64, Box<dyn Error>> {
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{session_id}", proof.provider.origin),
        token: Some(login_token),
        body: Vec::new(),
    };
    let reply = require_success(send(proof.provider, SESSION_READ_LIMITS, call)?)?;
    let raw: Value = serde_json::from_slice(reply.body())?;
    let stamp = raw
        .pointer("/session/expirationDate")
        .and_then(Value::as_str)
        .ok_or("no expirationDate")?;
    let expires = OffsetDateTime::parse(stamp, &Rfc3339)?;
    Ok((expires - OffsetDateTime::now_utc()).whole_seconds())
}


fn good_login(proof: &Proof, runtime: &core_api::model::OidcRuntime) -> Result<(), Box<dyn Error>> {
    let context = oidc_context(runtime);
    let mut pending = PendingMap::new();
    let started = OffsetDateTime::now_utc();
    let request = open_auth_request(proof.provider, &context, &mut pending, started, (os_random, SOURCE))?;
    let challenge = fresh(proof, USER)?;
    let (_, assertion) = sign(proof, &challenge.challenge, proof.origin, FLAGS_GOOD)?;
    let granted = passkey_login(proof.provider, &runtime.config, &request, (challenge, &assertion), (started, SOURCE))?;
    let callback = &granted.callback;
    let login = take_pending(&mut pending, &callback.state, OffsetDateTime::now_utc()).map_err(|denial| format!("pending: {denial:?}"))?;
    let identity = fetch(runtime, login, &callback.code).map_err(|denial| format!("exchange: {denial:?}"))?;
    say("good", &format!("outcome=granted subject={} amr={:?}", identity.subject, identity.amr))?;
    drop(granted);
    Ok(())
}


fn refusals(proof: &Proof, runtime: &core_api::model::OidcRuntime) -> Result<(), Box<dyn Error>> {
    let login_token = token(proof)?;
    let request = core_api::zitadel_login::AuthRequest {
        id: "V2_0".to_owned(),
        state: "unused".to_owned(),
    };
    let started = OffsetDateTime::now_utc();
    let forged_origin = fresh(proof, USER)?;
    let (_, forged) = sign(proof, &forged_origin.challenge, FOREIGN_ORIGIN, FLAGS_GOOD)?;
    let direct = set_passkey_assertion(proof.provider, &login_token, &forged_origin.session, &forged);
    say("foreign_origin_zitadel_alone", &text_of(&direct))?;
    delete_counted(proof.provider, &login_token, &forged_origin.session.id);
    let second = fresh(proof, USER)?;
    let (_, again) = sign(proof, &second.challenge, FOREIGN_ORIGIN, FLAGS_GOOD)?;
    let outcome = passkey_login(proof.provider, &runtime.config, &request, (second, &again), (started, SOURCE));
    say("foreign_origin_ostyr", &text_of(&outcome))?;
    let first = fresh(proof, USER)?;
    let (_, good) = sign(proof, &first.challenge, proof.origin, FLAGS_GOOD)?;
    let accepted = set_passkey_assertion(proof.provider, &login_token, &first.session, &good);
    say("same_session_first", &text_of(&accepted))?;
    let replayed = set_passkey_assertion(proof.provider, &login_token, &first.session, &good);
    say("same_session_replay", &text_of(&replayed))?;
    delete_counted(proof.provider, &login_token, &first.session.id);
    let other = fresh(proof, USER)?;
    let cross = set_passkey_assertion(proof.provider, &login_token, &other.session, &good);
    say("cross_session_replay_zitadel_alone", &text_of(&cross))?;
    let ostyr = passkey_login(proof.provider, &runtime.config, &request, (other, &good), (started, SOURCE));
    say("cross_session_replay_ostyr", &text_of(&ostyr))?;
    let uv_session = fresh(proof, USER)?;
    let (_, no_uv) = sign(proof, &uv_session.challenge, proof.origin, FLAGS_NO_UV)?;
    let uv_direct = set_passkey_assertion(proof.provider, &login_token, &uv_session.session, &no_uv);
    say("uv_off_zitadel_alone", &text_of(&uv_direct))?;
    delete_counted(proof.provider, &login_token, &uv_session.session.id);
    let uv_second = fresh(proof, USER)?;
    let (_, no_uv_again) = sign(proof, &uv_second.challenge, proof.origin, FLAGS_NO_UV)?;
    let uv_ostyr = passkey_login(proof.provider, &runtime.config, &request, (uv_second, &no_uv_again), (started, SOURCE));
    say("uv_off_ostyr", &text_of(&uv_ostyr))
}


fn users(proof: &Proof, names: &[String]) -> Result<(), Box<dyn Error>> {
    names.iter().try_for_each(|name| -> Result<(), Box<dyn Error>> {
        let outcome = fresh(proof, name);
        say(&format!("user_{name}"), &text_of(&outcome))
    })
}


fn lifetime(proof: &Proof) -> Result<(), Box<dyn Error>> {
    let login_token = token(proof)?;
    let challenge = fresh(proof, USER)?;
    let before = expiry_after(proof, &challenge.session.id, &login_token)?;
    let (_, assertion) = sign(proof, &challenge.challenge, proof.origin, FLAGS_GOOD)?;
    set_passkey_assertion(proof.provider, &login_token, &challenge.session, &assertion)?;
    let after = expiry_after(proof, &challenge.session.id, &login_token)?;
    say("lifetime", &format!("seconds_to_expiry_before_patch={before} after_patch={after}"))?;
    delete_counted(proof.provider, &login_token, &challenge.session.id);
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [config, secret_file, ca_file, zitadel, signer, state, origin, extra @ ..] = arguments.as_slice() else {
        Err("usage: zitadel_passkey_proof <oidc.yaml> <secret> <ca pem> <zitadel.yaml> <signer.py> <state.json> <origin> [other users]")?
    };
    let files = OidcFiles {
        config: PathBuf::from(config),
        ca_file: Some(PathBuf::from(ca_file)),
        secret_file: PathBuf::from(secret_file),
        zitadel_login: Some(PathBuf::from(zitadel)),
    };
    let runtime = load_oidc(&files, &builtin_catalog())?;
    let provider = runtime.zitadel.as_ref().ok_or("no zitadel_login runtime")?;
    let proof = Proof {
        provider,
        signer,
        state,
        origin,
    };
    good_login(&proof, &runtime)?;
    refusals(&proof, &runtime)?;
    users(&proof, extra)?;
    lifetime(&proof)
}
