//! Lab proof of the shell claim. `shell_claim_live server <config.yaml>` serves the claim route with a stub relay that answers a signed reply; `shell_claim_live client <address> <server_name> <certificate> <key> <platform_ca> <session_id>` claims it. Both print the SHA-256 proof of the secret.
use agent_channel::agent_app::now_seconds;
use agent_channel::client::connect_channel;
use agent_channel::desktop_client::sign_message;
use agent_channel::model::{ClientTlsPaths, RelayError, ShellClaimInput, ShellClaimState, ShellOrder, Sources};
use agent_channel::server_app::{bind_relay, bind_server, file_sources, load_server_file, run_server};
use agent_channel::shell_claim_client::claim_shell;
use agent_channel::tls::client_config;
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use agent_command::shell_claim::{new_shell_secret, parse_shell_claim, seal_secret, sign_shell_reply, ShellReplyFields, ShellSecret};
use agent_command::shell_frame::{open_channel, seal, Outgoing, Role};
use agent_command::sign::os_random;
use agent_command::types::BoxError;
use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey};
use ring::digest::{digest, SHA256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::io::{stdout, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;


const USAGE: &str = "usage: shell_claim_live server <config.yaml> | client <address> <server_name> <certificate> <key> <platform_ca> <session_id>";


const KEY_ID: &str = "shell-live-1";


const KEY_SEED_BYTE: u8 = 0x42;


const KEY_SEED_BYTES: usize = 32;


const PROOF_TENANT: &str = "proof-tenant";


const PROOF_AGENT: &str = "proof-agent";


const PROOF_SESSION: &str = "proof-session";


const KEY_LIFETIME_SECONDS: u64 = 86_400;


const CLIENT_ARGUMENTS: usize = 8;


const HOLD_VARIABLE: &str = "SHELL_LIVE_HOLD_SECONDS";


const MAX_LIVE_CLAIMS: usize = 4;


const SERVER_ARGUMENTS: usize = 3;


const CONFIG_ARGUMENT: usize = 2;


fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[KEY_SEED_BYTE; KEY_SEED_BYTES])
}


fn proof_of(secret: ShellSecret) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut channel = open_channel(secret, Role::Agent, PROOF_TENANT, PROOF_AGENT, PROOF_SESSION)?;
    let probe = seal(&mut channel.send, &Outgoing::Tick)?;
    Ok(HEXLOWER.encode(digest(&SHA256, &probe).as_ref()))
}


fn stub_reply(claim: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let parsed = parse_shell_claim(claim)?;
    let secret = new_shell_secret(os_random)?;
    let sealed = seal_secret(&parsed, &secret, os_random)?;
    writeln!(stdout(), "server secret proof {}", proof_of(secret)?)?;
    let fields = ShellReplyFields {
        key_id: KEY_ID.to_owned(),
        claim_digest: digest(&SHA256, &parsed.signed).as_ref().to_vec(),
        session_id: parsed.fields.session_id.clone(),
        issued_at: parsed.fields.issued_at,
        sealed,
    };
    let key = signing_key();
    let signer = move |message: &[u8]| Ok::<_, BoxError>(key.sign(message).to_bytes().to_vec());
    Ok(sign_shell_reply(&fields, &signer)?)
}


fn live_state() -> Arc<ShellClaimState> {
    Arc::new(ShellClaimState {
        relay: Box::new(|identity, claim| {
            Box::pin(async move {
                writeln!(
                    stdout(),
                    "relay saw {}@{} and {} claim bytes",
                    identity.tenant,
                    identity.agent_id,
                    claim.len()
                )
                .map_err(|_| RelayError::Failed)?;
                stub_reply(&claim).map_err(|_| RelayError::Refused)
            })
        }),
        running: Mutex::new(HashSet::new()),
        max_concurrent: MAX_LIVE_CLAIMS,
    })
}


async fn serve(path: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
    let file = load_server_file(Path::new(path))?;
    let listener = bind_server(&file).await?;
    let relay = bind_relay(&file).await?;
    let sources = Sources {
        shell_claim: Some(live_state()),
        ..file_sources(&file)?
    };
    let shutdown = Box::pin(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "cannot wait for the stop signal");
        }
    });
    Ok(run_server(file, listener, relay, shutdown, sources, None).await?)
}


fn trusted_keys() -> TrustedKeys {
    let key = TrustedKey {
        class: KeyClass::Sensitive,
        public_key: signing_key().verifying_key(),
        not_before: 0,
        not_after: now_seconds() + KEY_LIFETIME_SECONDS,
        revoked: false,
        actions: Some(BTreeSet::from(["open_shell".to_owned()])),
    };
    TrustedKeys {
        keys: BTreeMap::from([(KEY_ID.to_owned(), key)]),
    }
}


async fn claim(arguments: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
    match arguments {
        [_program, _mode, address, server_name, certificate, key, platform_ca, session] => {
            let paths = ClientTlsPaths {
                certificate: PathBuf::from(certificate),
                key: PathBuf::from(key),
                platform_ca: PathBuf::from(platform_ca),
            };
            let config = client_config(&paths)?;
            let channel = connect_channel(address.parse::<SocketAddr>()?, Arc::clone(&config), server_name).await?;
            let hold: u64 = std::env::var(HOLD_VARIABLE).ok().map(|text| text.parse()).transpose()?.unwrap_or(0);
            tokio::time::sleep(Duration::from_secs(hold)).await;
            let keys = trusted_keys();
            let input = ShellClaimInput {
                config: &config,
                keys: &keys,
                fill: os_random,
                sign: sign_message,
                clock: &now_seconds,
            };
            let order = ShellOrder {
                key_id: KEY_ID,
                session_id: session,
            };
            let secret = claim_shell(channel, &input, &order).await?;
            writeln!(stdout(), "client secret proof {}", proof_of(secret)?)?;
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().collect();
    match (arguments.get(1).map(String::as_str), arguments.len()) {
        (Some("server"), SERVER_ARGUMENTS) => serve(arguments.get(CONFIG_ARGUMENT).ok_or(USAGE)?).await,
        (Some("client"), CLIENT_ARGUMENTS) => claim(&arguments).await,
        _ => Err(USAGE.into()),
    }
}
