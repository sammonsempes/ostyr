//! Usage: `desktop_claim_server <config.yaml> <command key seed hex> <key id> <device token>`: the channel server of `channel_server` with the desktop claim route mounted, answering every verified claim with a sealed grant (the token and a random password). A lab double of the platform's route, never a product.
use agent_channel::model::{DesktopState, Identity, RelayError};
use agent_channel::server_app::{bind_relay, bind_server, file_sources, load_server_file, run_server};
use agent_channel::types::{RelayFn, RelayFuture};
use agent_command::desktop_claim::{parse_claim, seal_grant, sign_reply, Grant, ReplyFields};
use agent_command::sign::os_random;
use agent_command::types::BoxError;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::path::Path;
use std::sync::{Arc, Mutex};


const USAGE: &str = "usage: desktop_claim_server <config.yaml> <seed hex> <key id> <device token>";


const SEED_BYTES: usize = 32;


const PASSWORD_BYTES: usize = 16;


const MAX_RELAYS: usize = 4;


const HEX_DIGITS_PER_BYTE: usize = 2;


const HEX_RADIX: u32 = 16;


fn seed_of(hex: &str) -> Result<[u8; SEED_BYTES], Box<dyn Error + Send + Sync>> {
    let bytes = hex
        .as_bytes()
        .chunks(HEX_DIGITS_PER_BYTE)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, HEX_RADIX)?))
        .collect::<Result<Vec<u8>, Box<dyn Error + Send + Sync>>>()?;
    Ok(bytes.try_into().map_err(|_| "the seed is not 32 bytes")?)
}


fn reply_for(frame: &[u8], key: &SigningKey, key_id: &str, token: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let claim = parse_claim(frame)?;
    tracing::info!(consent = ?claim.fields.consent, session = %claim.fields.session_id, "desktop claim answered");
    let mut random = [0; PASSWORD_BYTES];
    os_random(&mut random)?;
    let password: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let grant = Grant {
        device_token: token.to_owned().into(),
        password: password.into(),
    };
    let fields = ReplyFields {
        key_id: key_id.to_owned(),
        claim_digest: Sha256::digest(&claim.signed).to_vec(),
        session_id: claim.fields.session_id.clone(),
        issued_at: claim.fields.issued_at,
        sealed: seal_grant(&claim, &grant, os_random)?,
    };
    let owned = key.clone();
    let signer = move |message: &[u8]| Ok::<_, BoxError>(owned.sign(message).to_bytes().to_vec());
    Ok(sign_reply(&fields, &signer)?)
}


fn relay_fn(key: SigningKey, key_id: String, token: String) -> RelayFn {
    Box::new(move |_identity: Identity, frame: Vec<u8>| -> RelayFuture {
        let answer = reply_for(&frame, &key, &key_id, &token).map_err(|error| {
            tracing::warn!(%error, "desktop claim refused");
            RelayError::Failed
        });
        Box::pin(async move { answer })
    })
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let mut arguments = std::env::args().skip(1);
    let (path, seed, key_id, token) = (
        arguments.next().ok_or(USAGE)?,
        arguments.next().ok_or(USAGE)?,
        arguments.next().ok_or(USAGE)?,
        arguments.next().ok_or(USAGE)?,
    );
    let file = load_server_file(Path::new(&path))?;
    let listener = bind_server(&file).await?;
    let relay = bind_relay(&file).await?;
    let mut sources = file_sources(&file)?;
    sources.desktop = Some(Arc::new(DesktopState {
        relay: relay_fn(SigningKey::from_bytes(&seed_of(&seed)?), key_id, token),
        running: Mutex::default(),
        max_concurrent: MAX_RELAYS,
    }));
    let shutdown = Box::pin(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "cannot wait for the stop signal");
        }
    });
    Ok(run_server(file, listener, relay, shutdown, sources, None).await?)
}
