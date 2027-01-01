use crate::fake::{execute, new_fake, Fake, Stored};
use crate::types::{TestError, TestResult};
use agent_channel::model::Revocations;
use agent_command::desktop_claim::new_claim_keypair;
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use agent_command::shell_claim::{encode_shell_claim, parse_shell_claim, shell_claim_bytes, ParsedShellClaim, ShellClaimFields};
use agent_command::sign::{memory_signer, os_random};
use agent_command::types::{ClaimSecret, FillFn};
use core_audit::model::NewEntry;
use ed25519_dalek::SigningKey;
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ED25519};
use remote_shell::claim_check::trust_anchors;
use remote_shell::claim_model::{ClaimParts, SecretStore, Verification};
use remote_shell::types::SharedStore;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls_pki_types::CertificateDer;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;


pub const NOW: u64 = 1_800_000_000;


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "globex";


pub const AGENT: &str = "pc-1";


pub const OTHER_AGENT: &str = "pc-2";


pub const SESSION: &str = "s-0001";


pub const SESSION_TWO: &str = "s-0002";


pub const KEY_ID: &str = "shell-1";


pub const REPLY_SEED: u8 = 9;


pub const FILL_BYTE: u8 = 0x5a;


pub const SEED_BYTES: usize = 32;


pub const SERIAL_BYTES: usize = 8;


pub const ROW_OPENED: i64 = 1_799_999_990;


pub const ROW_EXPIRES: i64 = 1_800_000_060;


pub const EXPIRED_FROM: i32 = 2000;


pub const EXPIRED_TO: i32 = 2001;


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
    pub audit: Arc<Mutex<Vec<NewEntry>>>,
    pub secrets: Arc<SecretStore>,
}


pub struct ClaimSpec<'leaf> {
    pub tenant: String,
    pub agent: String,
    pub session: String,
    pub issued_at: u64,
    pub leaf: &'leaf Leaf,
}


pub struct Built {
    pub payload: Vec<u8>,
    pub secret: ClaimSecret,
    pub parsed: ParsedShellClaim,
}


pub fn make_authority() -> Result<Authority, TestError> {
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


pub fn issue_leaf(authority: &Authority, spec: &LeafSpec) -> Result<Leaf, TestError> {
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


pub fn sign_with(leaf: &Leaf, message: &[u8]) -> Result<Vec<u8>, TestError> {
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


pub fn claim_for<'leaf>(leaf: &'leaf Leaf, session: &str) -> ClaimSpec<'leaf> {
    ClaimSpec {
        tenant: TENANT.to_owned(),
        agent: AGENT.to_owned(),
        session: session.to_owned(),
        issued_at: NOW,
        leaf,
    }
}


pub fn fields_of(spec: &ClaimSpec<'_>, public: Vec<u8>) -> ShellClaimFields {
    ShellClaimFields {
        claim_key: public,
        tenant: spec.tenant.clone(),
        agent: spec.agent.clone(),
        session_id: spec.session.clone(),
        issued_at: spec.issued_at,
        certificate: spec.leaf.der.clone(),
    }
}


pub fn build_claim(spec: &ClaimSpec<'_>) -> Result<Built, TestError> {
    let (secret, public) = new_claim_keypair(os_random)?;
    let fields = fields_of(spec, public);
    let signature = sign_with(spec.leaf, &shell_claim_bytes(&fields)?)?;
    let payload = encode_shell_claim(&fields, &signature)?;
    let parsed = parse_shell_claim(&payload)?;
    Ok(Built { payload, secret, parsed })
}


pub fn signed_by_other(spec: &ClaimSpec<'_>, signer: &Leaf) -> Result<Vec<u8>, TestError> {
    let (_secret, public) = new_claim_keypair(os_random)?;
    let fields = fields_of(spec, public);
    let signature = sign_with(signer, &shell_claim_bytes(&fields)?)?;
    Ok(encode_shell_claim(&fields, &signature)?)
}


pub fn new_env() -> Result<Env, TestError> {
    Ok(Env {
        fake: new_fake(),
        authority: make_authority()?,
        revocations: watch::channel(Revocations::default()).0,
        audit: Arc::new(Mutex::new(Vec::new())),
        secrets: Arc::new(SecretStore::default()),
    })
}


pub fn now_fn() -> u64 {
    NOW
}


pub fn constant_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(FILL_BYTE);
    Ok(())
}


pub fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub fn reply_key() -> SigningKey {
    SigningKey::from_bytes(&[REPLY_SEED; SEED_BYTES])
}


pub fn shell_keys(scope: &[&str]) -> TrustedKeys {
    TrustedKeys {
        keys: BTreeMap::from([(
            KEY_ID.to_owned(),
            TrustedKey {
                class: KeyClass::Sensitive,
                public_key: reply_key().verifying_key(),
                not_before: 0,
                not_after: u64::MAX,
                revoked: false,
                actions: Some(scope.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()),
            },
        )]),
    }
}


pub fn store_of(env: &Env) -> SharedStore {
    let fake = Arc::clone(&env.fake);
    Arc::new(move |scope, statement| Box::pin(execute(Arc::clone(&fake), scope, statement)))
}


pub fn parts(env: &Env) -> Result<ClaimParts, TestError> {
    let recorded = Arc::clone(&env.audit);
    let authority = vec![CertificateDer::from(env.authority.der.clone())];
    Ok(ClaimParts {
        verification: Verification {
            anchors: trust_anchors(&authority)?,
            revocations: env.revocations.subscribe(),
        },
        store: store_of(env),
        audit: Box::new(move |entry| {
            if let Ok(mut held) = recorded.lock() {
                held.push(entry.clone());
            }
            core_audit::log::append(&core_audit::log::genesis_log(std::io::sink()), entry)
        }),
        secrets: Arc::clone(&env.secrets),
        reply_signer: memory_signer(reply_key()),
        reply_key_id: KEY_ID.to_owned(),
        fill: constant_fill as FillFn,
        now: now_fn,
    })
}


pub fn put_row(fake: &Fake, tenant: &str, session: &str, agent: &str) -> TestResult {
    let mut rows = fake.rows.lock().map_err(|_poisoned| "poisoned")?;
    rows.push(Stored {
        tenant: tenant.to_owned(),
        session: session.to_owned(),
        agent: agent.to_owned(),
        key_id: KEY_ID.to_owned(),
        opened_at: ROW_OPENED,
        expires_at: ROW_EXPIRES,
        closed: false,
        claimed_at: None,
    });
    Ok(())
}


pub fn row_of(fake: &Fake, tenant: &str, session: &str) -> Result<Stored, TestError> {
    let rows = fake.rows.lock().map_err(|_poisoned| "poisoned")?;
    rows.iter()
        .find(|stored| stored.tenant == tenant && stored.session == session)
        .cloned()
        .ok_or_else(|| "no such row".into())
}


pub fn audit_entries(env: &Env) -> Result<Vec<NewEntry>, TestError> {
    Ok(env.audit.lock().map_err(|_poisoned| "poisoned")?.clone())
}
