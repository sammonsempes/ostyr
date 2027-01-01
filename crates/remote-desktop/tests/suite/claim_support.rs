use crate::common::types::{Recorded, TestResult};
use crate::common::{signing_key, NOW};
use crate::register_fake::{execute, fake, Fake, Stored};
use agent_channel::model::Revocations;
use agent_command::desktop_claim::{claim_bytes, encode_claim, new_claim_keypair, parse_claim, ClaimFields, Consent, ParsedClaim};
use agent_command::types::ClaimSecret;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use ed25519_dalek::{Signer, SigningKey};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ED25519};
use remote_desktop::claim_check::trust_anchors;
use remote_desktop::claim_model::{ClaimParts, ClaimPeer, Verification};
use remote_desktop::credentials::new_credentials;
use remote_desktop::register_model::{ConsentRule, SessionRecord, StoredState};
use remote_desktop::sign::{memory_signer, os_random};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls_pki_types::CertificateDer;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;


pub const TENANT: &str = "acme";


pub const AGENT: &str = "pc-1";


pub const OTHER_AGENT: &str = "pc-2";


pub const DEVICE_PEER: &str = "agentpc1";


pub const ASSET: &str = "host-1";


pub const REPLY_SEED: u8 = 9;


pub const REPLY_KEY_ID: &str = "desktop-1";


pub const RELAY_KEY_ID: &str = "relay-1";


pub const SESSION_ONE: &str = "00000000000000000000000000000001";


pub const SESSION_TWO: &str = "00000000000000000000000000000002";


pub const SESSION_UNKNOWN: &str = "000000000000000000000000000000ff";


pub const ROW_SECONDS: i64 = 3_600;


pub const ROW_LIVE_SECONDS: i64 = 185;


pub const WINDOW_BEFORE: u64 = 86_400;


pub const WINDOW_AFTER: u64 = 3_600;


pub const EXPIRED_FROM: i32 = 2000;


pub const EXPIRED_TO: i32 = 2001;


pub const SERIAL_BYTES: usize = 8;


pub struct Authority {
    pub der: Vec<u8>,
    pub issuer: Issuer<'static, KeyPair>,
}


pub struct Leaf {
    pub der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub ed25519: bool,
}


pub struct LeafSpec {
    pub uris: Vec<String>,
    pub expired: bool,
    pub client_auth: bool,
    pub ed25519: bool,
    pub serial: Option<u64>,
}


pub struct Env {
    pub fake: Arc<Fake>,
    pub authority: Authority,
    pub revocations: watch::Sender<Revocations>,
    pub audit: Recorded,
}


pub fn make_authority() -> Result<Authority, Box<dyn std::error::Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        der: certificate.der().to_vec(),
        issuer: Issuer::new(params, key),
    })
}


pub fn agent_uri(tenant: &str, agent: &str) -> String {
    format!("urn:ostyr:agent:{tenant}:{agent}")
}


pub fn spec_for(tenant: &str, agent: &str) -> LeafSpec {
    LeafSpec {
        uris: vec![agent_uri(tenant, agent)],
        expired: false,
        client_auth: true,
        ed25519: false,
        serial: None,
    }
}


pub fn issue_leaf(authority: &Authority, spec: &LeafSpec) -> Result<Leaf, Box<dyn std::error::Error>> {
    let key = if spec.ed25519 {
        KeyPair::generate_for(&PKCS_ED25519)?
    } else {
        KeyPair::generate()?
    };
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    if spec.client_auth {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    }
    spec.uris
        .iter()
        .try_for_each(|uri| Ia5String::try_from(uri.as_str()).map(|name| params.subject_alt_names.push(SanType::URI(name))))?;
    if spec.expired {
        params.not_before = rcgen::date_time_ymd(EXPIRED_FROM, 1, 1);
        params.not_after = rcgen::date_time_ymd(EXPIRED_TO, 1, 1);
    }
    if let Some(serial) = spec.serial {
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial.to_be_bytes()));
    }
    let certificate = params.signed_by(&key, &authority.issuer)?;
    Ok(Leaf {
        der: certificate.der().to_vec(),
        key_der: key.serialize_der(),
        ed25519: spec.ed25519,
    })
}


pub fn sign_with(leaf: &Leaf, message: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if leaf.ed25519 {
        Ok(Ed25519KeyPair::from_pkcs8(&leaf.key_der)
            .map_err(|error| error.to_string())?
            .sign(message)
            .as_ref()
            .to_vec())
    } else {
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf.key_der, &SystemRandom::new()).map_err(|error| error.to_string())?;
        Ok(pair
            .sign(&SystemRandom::new(), message)
            .map_err(|error| error.to_string())?
            .as_ref()
            .to_vec())
    }
}


pub struct ClaimSpec<'leaf> {
    pub tenant: String,
    pub agent: String,
    pub session: String,
    pub consent: Consent,
    pub issued_at: u64,
    pub leaf: &'leaf Leaf,
    pub claim_key: Option<Vec<u8>>,
}


pub fn claim_for<'leaf>(leaf: &'leaf Leaf, session: &str) -> ClaimSpec<'leaf> {
    ClaimSpec {
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session: session.to_owned(),
        consent: Consent::Granted,
        issued_at: NOW,
        leaf,
        claim_key: None,
    }
}


pub struct Built {
    pub payload: Vec<u8>,
    pub secret: ClaimSecret,
    pub parsed: ParsedClaim,
}


pub fn fields_of(spec: &ClaimSpec<'_>, public: Vec<u8>) -> ClaimFields {
    ClaimFields {
        claim_key: public,
        tenant: spec.tenant.clone(),
        agent: spec.agent.clone(),
        session_id: spec.session.clone(),
        consent: spec.consent,
        issued_at: spec.issued_at,
        certificate: spec.leaf.der.clone(),
    }
}


pub fn build_claim(spec: &ClaimSpec<'_>) -> Result<Built, Box<dyn std::error::Error>> {
    let (secret, generated) = new_claim_keypair(os_random)?;
    let public = spec.claim_key.clone().unwrap_or(generated);
    let fields = fields_of(spec, public);
    let signature = sign_with(spec.leaf, &claim_bytes(&fields)?)?;
    let payload = encode_claim(&fields, &signature)?;
    let parsed = parse_claim(&payload)?;
    Ok(Built { payload, secret, parsed })
}


pub fn built_with_signature(spec: &ClaimSpec<'_>, signed_fields: &ClaimSpec<'_>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (_secret, public) = new_claim_keypair(os_random)?;
    let signature = sign_with(signed_fields.leaf, &claim_bytes(&fields_of(signed_fields, public.clone()))?)?;
    Ok(encode_claim(&fields_of(spec, public), &signature)?)
}


pub fn new_env() -> Result<Env, Box<dyn std::error::Error>> {
    Ok(Env {
        fake: fake(),
        authority: make_authority()?,
        revocations: watch::channel(Revocations::default()).0,
        audit: Arc::new(Mutex::new(Vec::new())),
    })
}


pub fn now_fn() -> u64 {
    NOW
}


pub fn parts(env: &Env) -> Result<ClaimParts, Box<dyn std::error::Error>> {
    let fake_handle = Arc::clone(&env.fake);
    let log = genesis_log(io::sink());
    let recorded = Arc::clone(&env.audit);
    let reply_key = signing_key(REPLY_SEED);
    let authority = vec![CertificateDer::from(env.authority.der.clone())];
    Ok(ClaimParts {
        verification: Verification {
            anchors: trust_anchors(&authority)?,
            revocations: env.revocations.subscribe(),
        },
        store: Box::new(move |scope, statement| Box::pin(execute(Arc::clone(&fake_handle), scope, statement))),
        peers: Box::new(|tenant, asset| {
            (tenant == TENANT && asset == ASSET).then(|| ClaimPeer {
                agent_id: AGENT.to_owned(),
                peer: DEVICE_PEER.to_owned(),
            })
        }),
        audit: Box::new(move |entry| {
            if let Ok(mut held) = recorded.lock() {
                held.push(entry.clone());
            }
            append(&log, entry)
        }),
        credentials: Arc::new(new_credentials()),
        reply_signer: reply_signer(reply_key),
        reply_key_id: REPLY_KEY_ID.to_owned(),
        relay_signer: memory_signer(signing_key(crate::common::RELAY_SEED)),
        relay_key_id: RELAY_KEY_ID.to_owned(),
        relay_window: (NOW - WINDOW_BEFORE, NOW + WINDOW_AFTER),
        fill: os_random,
        now: now_fn,
    })
}


pub fn reply_signer(key: SigningKey) -> Box<agent_command::types::SignerFn> {
    Box::new(move |message| Ok(key.sign(message).to_bytes().to_vec()))
}


pub fn put_row(fake: &Fake, tenant: &str, session: &str, agent: &str, rule: ConsentRule, state: StoredState) -> TestResult {
    let mut rows = fake.rows.lock().map_err(|_poisoned| "poisoned")?;
    rows.push(Stored {
        tenant: tenant.to_owned(),
        record: SessionRecord {
            session_id: session.to_owned(),
            requester: "alice".to_owned(),
            asset: ASSET.to_owned(),
            agent_id: agent.to_owned(),
            state,
            consent_rule: rule,
            consent: None,
            refusal: None,
            max_seconds: ROW_SECONDS,
            opened_at: i64::try_from(NOW)?,
            live_until: i64::try_from(NOW)? + ROW_LIVE_SECONDS,
            issued_at: None,
            closed_at: None,
        },
    });
    Ok(())
}


pub fn state_of_row(fake: &Fake, tenant: &str, session: &str) -> Result<Option<StoredState>, Box<dyn std::error::Error>> {
    let rows = fake.rows.lock().map_err(|_poisoned| "poisoned")?;
    Ok(rows
        .iter()
        .find(|stored| stored.tenant == tenant && stored.record.session_id == session)
        .map(|stored| stored.record.state))
}


pub fn audit_entries(env: &Env) -> Result<Vec<NewEntry>, Box<dyn std::error::Error>> {
    Ok(env.audit.lock().map_err(|_poisoned| "poisoned")?.clone())
}
