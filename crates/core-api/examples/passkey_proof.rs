//! Live proof driver: `passkey_proof <ostyr-auth> <directory> <base url> <ca pem> <rp id> <origin>` registers a software passkey, then logs in over HTTPS.

use core_api::oidc::provider_agent;
use data_encoding::BASE64URL_NOPAD;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::io::{stdout, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use ureq::Agent;
use webauthn_authenticator_rs::prelude::{Url, WebauthnAuthenticator};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;


const PASSWORD: &str = "correct-horse-battery";


const FORGED_MARKER: &str = "FORGEDMARKERLIVE";


const FORGED_REPEAT: usize = 700;


const SERVER_WAIT_ATTEMPTS: u32 = 100;


const SERVER_WAIT_STEP: std::time::Duration = std::time::Duration::from_millis(200);


const SOURCE: &str = "10.0.0.7";


const REPLY_PARTS: usize = 3;


const KEY_BYTES: usize = 32;


const KEY_FILL: u8 = 9;


#[cfg(unix)]
const OWNER_ONLY: u32 = 0o600;


const UUID_BYTES: usize = 16;


const USER_HANDLE_DOMAIN: &str = "ostyr-webauthn-user:";


const BODY_LIMIT: u64 = 1_048_576;


const HTTP_OK: u16 = 200;


const HTTP_BAD_REQUEST: u16 = 400;


const HTTP_UNAUTHORIZED: u16 = 401;


struct Tool {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}


struct Rig {
    binary: String,
    directory: String,
    origin: Url,
    base: String,
    agent: Agent,
}


fn file_in(rig: &Rig, name: &str) -> String {
    Path::new(&rig.directory).join(name).display().to_string()
}


#[cfg(unix)]
fn private_file(path: &Path, content: &[u8]) -> Result<(), Box<dyn Error>> {
    fs::write(path, content)?;
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(OWNER_ONLY))?;
    Ok(())
}


#[cfg(not(unix))]
fn private_file(path: &Path, content: &[u8]) -> Result<(), Box<dyn Error>> {
    Ok(fs::write(path, content)?)
}


fn spawn(rig: &Rig) -> Result<Tool, Box<dyn Error>> {
    let mut child = Command::new(&rig.binary)
        .args(["accounts.json", "audit-cli.log", "key", "words", "webauthn.yaml"].map(|name| file_in(rig, name)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let input = child.stdin.take().ok_or("no stdin")?;
    let output = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    Ok(Tool { child, input, output })
}


fn read_reply(tool: &mut Tool) -> Result<String, Box<dyn Error>> {
    let mut line = String::new();
    tool.output.read_line(&mut line)?;
    Ok(line.trim().to_owned())
}


fn ask(tool: &mut Tool, command: &str) -> Result<String, Box<dyn Error>> {
    writeln!(tool.input, "{command}")?;
    tool.input.flush()?;
    read_reply(tool)
}


fn say(text: &str) -> Result<(), Box<dyn Error>> {
    Ok(writeln!(stdout(), "{text}")?)
}


fn expect(label: &str, holds: bool, detail: &str) -> Result<(), Box<dyn Error>> {
    say(&format!("{} {label}: {detail}", if holds { "PASS" } else { "FAIL" }))?;
    if holds {
        Ok(())
    } else {
        Err(format!("check failed: {label}").into())
    }
}


fn split_reply(reply: &str) -> Result<(String, String), Box<dyn Error>> {
    let mut parts = reply.splitn(REPLY_PARTS, ' ');
    parts.next();
    let identifier = parts.next().ok_or("no identifier")?.to_owned();
    Ok((identifier, parts.next().ok_or("no document")?.to_owned()))
}


fn user_handle(username: &str) -> String {
    let digest = Sha256::digest(format!("{USER_HANDLE_DOMAIN}{username}").as_bytes());
    let bytes: Vec<u8> = digest.iter().take(UUID_BYTES).copied().collect();
    BASE64URL_NOPAD.encode(&bytes)
}


fn register(rig: &Rig, tool: &mut Tool, soft: &mut SoftPasskey, token: &str) -> Result<String, Box<dyn Error>> {
    let (challenge, options) = split_reply(&ask(tool, &format!("wa-register-start {token} admin"))?)?;
    let response = soft.do_registration(rig.origin.clone(), serde_json::from_str(&options)?)?;
    let reply = ask(
        tool,
        &format!(
            "wa-register-finish {token} admin {challenge} soft-key {}",
            serde_json::to_string(&response)?
        ),
    )?;
    Ok(reply.strip_prefix("ok ").ok_or("registration refused")?.to_owned())
}


fn seed(rig: &Rig, soft: &mut SoftPasskey, rp_id: &str) -> Result<String, Box<dyn Error>> {
    fs::create_dir_all(&rig.directory)?;
    private_file(Path::new(&file_in(rig, "key")), &[KEY_FILL; KEY_BYTES])?;
    private_file(Path::new(&file_in(rig, "words")), b"password1234\n")?;
    let config = format!(
        "rp_id: {rp_id}\nrp_origin: {}\nrp_name: Ostyr\n",
        rig.origin.as_str().trim_end_matches('/')
    );
    private_file(Path::new(&file_in(rig, "webauthn.yaml")), config.as_bytes())?;
    let mut tool = spawn(rig)?;
    writeln!(tool.input, "bootstrap admin {PASSWORD}")?;
    let secret_line = read_reply(&mut tool)?;
    read_reply(&mut tool)?;
    let secret = secret_line.strip_prefix("secret ").ok_or("no secret")?.to_owned();
    let code = ask(&mut tool, &format!("totp {secret}"))?;
    let logged = ask(&mut tool, &format!("login admin {PASSWORD} {SOURCE} {code}"))?;
    let token = logged.strip_prefix("ok ").ok_or("admin login refused")?.to_owned();
    let credential = register(rig, &mut tool, soft, &token)?;
    drop(tool.input);
    tool.child.wait()?;
    expect("passkey registered through ostyr-auth", !credential.is_empty(), &credential)?;
    Ok(credential)
}


fn call(rig: &Rig, (method, path): (&str, &str), token: Option<&str>, body: &str) -> Result<(u16, String), Box<dyn Error>> {
    let mut request = rig
        .agent
        .request(method, &format!("{}{path}", rig.base))
        .set("Content-Type", "application/json");
    if let Some(value) = token {
        request = request.set("Authorization", &format!("Bearer {value}"));
    }
    let outcome = if body.is_empty() { request.call() } else { request.send_string(body) };
    let response = outcome.or_else(|error| match error {
        ureq::Error::Status(_, found) => Ok(found),
        other => Err(Box::new(other)),
    })?;
    let status = response.status();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), BODY_LIMIT), &mut text)?;
    Ok((status, text))
}


fn wait_for_server(rig: &Rig) -> Result<(u16, String), Box<dyn Error>> {
    let attempts = (0..SERVER_WAIT_ATTEMPTS).find_map(|_| {
        let attempt = call(rig, ("POST", "/auth/passkey/start"), None, "");
        if attempt.is_err() {
            std::thread::sleep(SERVER_WAIT_STEP);
        }
        attempt.ok()
    });
    attempts.map_or_else(|| call(rig, ("POST", "/auth/passkey/start"), None, ""), Ok)
}


fn sign(rig: &Rig, soft: &mut SoftPasskey, options: &Value, credential: &str) -> Result<Value, Box<dyn Error>> {
    let mut request = options.clone();
    *request.pointer_mut("/publicKey/allowCredentials").ok_or("no allowCredentials")? = json!([{ "type": "public-key", "id": credential }]);
    let mut response = serde_json::to_value(soft.do_authentication(rig.origin.clone(), serde_json::from_value(request)?)?)?;
    *response.pointer_mut("/response/userHandle").ok_or("no userHandle")? = json!(user_handle("admin"));
    Ok(response)
}


fn passwordless(rig: &Rig, soft: &mut SoftPasskey, credential: &str) -> Result<(), Box<dyn Error>> {
    let (start_status, started_text) = wait_for_server(rig)?;
    expect("start answers 200", start_status == HTTP_OK, &start_status.to_string())?;
    let started: Value = serde_json::from_str(&started_text)?;
    let challenge = started.get("challenge_id").and_then(Value::as_str).ok_or("no challenge id")?.to_owned();
    let response = sign(rig, soft, started.get("options").ok_or("no options")?, credential)?;
    let body = json!({ "challenge_id": challenge, "response": response }).to_string();
    let (finish_status, finished) = call(rig, ("POST", "/auth/passkey/finish"), None, &body)?;
    expect("passwordless login answers 200", finish_status == HTTP_OK, &finish_status.to_string())?;
    let token = serde_json::from_str::<Value>(&finished)?
        .get("token")
        .and_then(Value::as_str)
        .ok_or("no token")?
        .to_owned();
    let (me_status, me) = call(rig, ("GET", "/auth/me"), Some(&token), "")?;
    expect(
        "GET /auth/me accepts the passkey session",
        me_status == HTTP_OK && me.contains("admin"),
        &me,
    )?;
    let (replay_status, replayed) = call(rig, ("POST", "/auth/passkey/finish"), None, &body)?;
    expect("replaying the finished body is a 401", replay_status == HTTP_UNAUTHORIZED, &replayed)?;
    let unknown_body = json!({ "challenge_id": "00000000000000000000000000000000", "response": response }).to_string();
    let (unknown_status, unknown) = call(rig, ("POST", "/auth/passkey/finish"), None, &unknown_body)?;
    expect(
        "an unknown challenge is the same 401 body",
        unknown_status == HTTP_UNAUTHORIZED && unknown == replayed,
        &unknown,
    )?;
    let extra_body = json!({ "challenge_id": challenge, "response": response, "source": "x" }).to_string();
    let (extra_status, extra) = call(rig, ("POST", "/auth/passkey/finish"), None, &extra_body)?;
    expect("an extra key is a 400", extra_status == HTTP_BAD_REQUEST, &extra)?;
    forged(rig, soft, credential)
}


fn forged(rig: &Rig, soft: &mut SoftPasskey, credential: &str) -> Result<(), Box<dyn Error>> {
    forged_field(
        rig,
        soft,
        credential,
        "/response/authenticatorData",
        FORGED_MARKER.repeat(FORGED_REPEAT).as_bytes(),
    )?;
    let client_data = json!({ "type": "webauthn.get", "challenge": "AAAA", "origin": FORGED_MARKER }).to_string();
    forged_field(rig, soft, credential, "/response/clientDataJSON", client_data.as_bytes())
}


fn forged_field(rig: &Rig, soft: &mut SoftPasskey, credential: &str, pointer: &str, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let (_, started_text) = call(rig, ("POST", "/auth/passkey/start"), None, "")?;
    let started: Value = serde_json::from_str(&started_text)?;
    let challenge = started.get("challenge_id").and_then(Value::as_str).ok_or("no challenge id")?.to_owned();
    let mut response = sign(rig, soft, started.get("options").ok_or("no options")?, credential)?;
    *response.pointer_mut(pointer).ok_or("no forged field")? = json!(BASE64URL_NOPAD.encode(bytes));
    let body = json!({ "challenge_id": challenge, "response": response }).to_string();
    let (status, text) = call(rig, ("POST", "/auth/passkey/finish"), None, &body)?;
    expect(
        "a forged field is a 401 without its text",
        status == HTTP_UNAUTHORIZED && !text.contains(FORGED_MARKER),
        &text,
    )
}


fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    match arguments {
        [binary, directory, base, ca_pem, rp_id, origin] => {
            let pem = fs::read(ca_pem)?;
            let rig = Rig {
                binary: binary.clone(),
                directory: directory.clone(),
                origin: Url::parse(origin)?,
                base: base.clone(),
                agent: provider_agent(Some(&pem))?,
            };
            let mut soft = SoftPasskey::new(true);
            let credential = seed(&rig, &mut soft, rp_id)?;
            passwordless(&rig, &mut soft, &credential)
        }
        _ => Err("usage: passkey_proof <ostyr-auth> <directory> <base url> <ca pem> <rp id> <origin>".into()),
    }
}


fn main() -> Result<(), Box<dyn Error>> {
    run(&std::env::args().skip(1).collect::<Vec<String>>())
}
