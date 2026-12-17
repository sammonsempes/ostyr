//! Usage: `rd_claim_client claim <nats.yaml> <leaf.pem> <leaf-key.pem> <keys.yaml> <key-id> <tenant> <agent> <session> <payload-out> | replay <nats.yaml> <tenant> <agent> <payload-file>`: a lab double of the agent's desktop claim.
#[cfg(unix)]
mod body {
    use agent_command::desktop_claim::{
        check_reply, claim_bytes, encode_claim, new_claim_keypair, open_grant, parse_claim, ClaimFields, Consent, ReplyExpectation,
    };
    use agent_command::model::TrustedKeys;
    use async_nats::ConnectOptions;
    use bytes::Bytes;
    use core_config::load::load_file;
    use platform::commands::now_seconds;
    use platform::commands_nats::{connect_options, NatsSettings};
    use remote_desktop::sign::os_random;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    use std::error::Error;
    use std::io::{stderr, stdout, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;


    const CLAIM_ARGUMENTS: usize = 9;


    const REPLAY_ARGUMENTS: usize = 4;


    const USAGE: &str = "usage: rd_claim_client claim <nats.yaml> <leaf.pem> <leaf-key.pem> <keys.yaml> <key-id> <tenant> <agent> <session> <payload-out> | replay <nats.yaml> <tenant> <agent> <payload-file>";


    async fn connect(settings_file: &str) -> Result<async_nats::Client, Box<dyn Error>> {
        let settings: NatsSettings = load_file(Path::new(settings_file))?;
        let options: ConnectOptions = connect_options(&settings, Arc::new(AtomicBool::new(false)))?;
        Ok(options.connect(settings.url.as_str()).await?)
    }


    async fn ask(client: &async_nats::Client, tenant: &str, agent: &str, payload: Vec<u8>) -> Option<Vec<u8>> {
        client
            .request(format!("desktop.claim.{tenant}.{agent}"), Bytes::from(payload))
            .await
            .ok()
            .map(|message| message.payload.to_vec())
    }


    async fn claim(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        let [nats, leaf_pem, key_pem, keys_file, key_id, tenant, agent, session, payload_out] =
            <&[String; CLAIM_ARGUMENTS]>::try_from(arguments).map_err(|_mismatch| USAGE)?;
        let leaf = CertificateDer::from_pem_file(leaf_pem)?;
        let key = PrivatePkcs8KeyDer::from_pem_file(key_pem)?;
        let (secret, public) = new_claim_keypair(os_random)?;
        let fields = ClaimFields {
            claim_key: public,
            tenant: tenant.clone(),
            agent: agent.clone(),
            session_id: session.clone(),
            consent: Consent::Granted,
            issued_at: now_seconds(),
            certificate: leaf.as_ref().to_vec(),
        };
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.secret_pkcs8_der(), &SystemRandom::new())
            .map_err(|error| error.to_string())?;
        let signature = pair
            .sign(&SystemRandom::new(), &claim_bytes(&fields)?)
            .map_err(|error| error.to_string())?;
        let payload = encode_claim(&fields, signature.as_ref())?;
        std::fs::write(payload_out, &payload)?;
        let parsed = parse_claim(&payload)?;
        let client = connect(nats).await?;
        match ask(&client, tenant, agent, payload).await {
            None => Ok("no reply".to_owned()),
            Some(frame) => {
                let keys: TrustedKeys = load_file(Path::new(keys_file))?;
                let expected = ReplyExpectation {
                    key_id,
                    session_id: session,
                    claim: &parsed,
                };
                let sealed = check_reply(&keys, &frame, &expected, now_seconds())?;
                let grant = open_grant(&secret, &parsed, &sealed)?;
                let digest: String = Sha256::digest(grant.password.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                Ok(format!("reply verified password_sha256={digest}"))
            }
        }
    }


    async fn replay(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        let [nats, tenant, agent, payload_file] = <&[String; REPLAY_ARGUMENTS]>::try_from(arguments).map_err(|_mismatch| USAGE)?;
        let client = connect(nats).await?;
        let answer = ask(&client, tenant, agent, std::fs::read(payload_file)?).await;
        Ok(answer.map_or("no reply".to_owned(), |frame| format!("reply of {} bytes", frame.len())))
    }


    async fn dispatch(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        match arguments.split_first() {
            Some((mode, rest)) if mode == "claim" => claim(rest).await,
            Some((mode, rest)) if mode == "replay" => replay(rest).await,
            _ => Err(USAGE.into()),
        }
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let outcome = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(Box::<dyn Error>::from)
            .and_then(|runtime| runtime.block_on(dispatch(&arguments)));
        match outcome {
            Ok(line) => writeln!(stdout(), "{line}").map(|()| ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    }
}


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    body::main_exit()
}


#[cfg(not(unix))]
fn main() {}
