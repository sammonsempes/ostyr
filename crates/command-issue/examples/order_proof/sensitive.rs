use agent_command::keys::class_name;
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys, RELEASE_SIGNATURE_BYTES};
use agent_command::verify::action_name;
use arc_swap::ArcSwap;
use command_issue::issue::{action_of, IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{issue_order, Order, OrderIssuer, MAX_ORDER_BYTES};
use command_issue::types::{HookFn, PublishFuture};
use core_pg::connect::connect;
use core_pg::settings::load_settings;
use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as FormatWrite;
use std::fs;
use std::io::{stdout, Write};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};


const TENANT: &str = "lab";


const DEADLINE: Duration = Duration::from_secs(30);


const ONE_DAY: u64 = 86_400;


const ROUTINE_SEED: u8 = 9;


const RELEASE_SEED: u8 = 21;


const POLICY_SEED: u8 = 22;


const SEED_LENGTH: usize = 32;


const SIGNATURE_BYTE: u8 = 0xAB;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const UPDATE_SIZE: u64 = 4_096;


const POLICY: &str = "settings:\n  interval: 30\n";


fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


fn pair_of(id: &str, seed: u8) -> Pair {
    let signing_key = SigningKey::from_bytes(&[seed; SEED_LENGTH]);
    Pair {
        key_id: id.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    }
}


fn key_of(pair: &Pair, class: KeyClass, actions: &[&str]) -> TrustedKey {
    TrustedKey {
        class,
        public_key: pair.public_key,
        not_before: 0,
        not_after: now_seconds() + ONE_DAY,
        revoked: false,
        actions: Some(actions.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()),
    }
}


fn keys_text(keys: &TrustedKeys) -> Result<String, Box<dyn Error>> {
    let mut text = String::from("keys:\n");
    for (id, key) in &keys.keys {
        writeln!(text, "  - id: {id}")?;
        writeln!(text, "    class: {}", class_name(key.class))?;
        writeln!(text, "    public_key: {}", HEXLOWER.encode(&key.public_key.to_bytes()))?;
        writeln!(
            text,
            "    not_before: {}\n    not_after: {}\n    revoked: false\n    actions:",
            key.not_before, key.not_after
        )?;
        for name in key.actions.iter().flatten() {
            writeln!(text, "      - {name}")?;
        }
    }
    Ok(text)
}


fn recording(shared: &Arc<Mutex<Vec<Order>>>) -> impl Fn(Order) -> PublishFuture + Send + Sync {
    let sent = Arc::clone(shared);
    move |order: Order| {
        sent.lock().unwrap_or_else(PoisonError::into_inner).push(order);
        Box::pin(async { Ok(()) })
    }
}


pub async fn issue_sensitive(settings: &Path, agent: &str, out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let client = connect(&load_settings(settings)?).await?;
    let routine = pair_of("routine-lab", ROUTINE_SEED);
    let release = pair_of("release-lab", RELEASE_SEED);
    let policy = pair_of("policy-lab", POLICY_SEED);
    let keys = TrustedKeys {
        keys: BTreeMap::from([
            (routine.key_id.clone(), key_of(&routine, KeyClass::Routine, &["ping", "collect_status"])),
            (release.key_id.clone(), key_of(&release, KeyClass::Sensitive, &["update"])),
            (policy.key_id.clone(), key_of(&policy, KeyClass::Sensitive, &["change_policy"])),
        ]),
    };
    let routine_slot = ArcSwap::from_pointee(routine);
    let release_slot = ArcSwap::from_pointee(release);
    let policy_slot = ArcSwap::from_pointee(policy);
    let sent: Arc<Mutex<Vec<Order>>> = Arc::new(Mutex::new(Vec::new()));
    let refusals = AtomicU64::new(0);
    let clock = now_seconds;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let publish = recording(&sent);
    let issuer = OrderIssuer {
        client: &client,
        keys: &keys,
        pairs: &routine_slot,
        release: Some(&release_slot),
        policy: Some(&policy_slot),
        limits: Limits::default(),
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: DEADLINE,
        clock: &clock,
        before_publish: hook,
        publish: &publish,
        agent_limit_refusals: &refusals,
    };
    let actions = [
        IssueAction::Ping,
        IssueAction::Update {
            version: "1.2.3".to_owned(),
            sha256: DIGEST.to_owned(),
            size: UPDATE_SIZE,
            release_signature: [SIGNATURE_BYTE; RELEASE_SIGNATURE_BYTES],
        },
        IssueAction::ChangePolicy {
            version: 1,
            policy: POLICY.to_owned(),
        },
        IssueAction::Ping,
    ];
    let mut report = stdout();
    for action in actions {
        let request = IssueRequest {
            tenant: TENANT,
            agent_id: agent,
            action,
        };
        let issued = issue_order(&issuer, &request).await?;
        writeln!(report, "issued {} sequence={}", action_name(&action_of(&request.action)), issued.sequence)?;
    }
    let lines: Vec<String> = sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|order| HEXLOWER.encode(&order.payload))
        .collect();
    let identifiers: Vec<String> = sent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|order| format!("{} {}", order.subject, order.message_id))
        .collect();
    fs::write(out_dir.join("orders.hex"), lines.join("\n") + "\n")?;
    fs::write(out_dir.join("message_ids.txt"), identifiers.join("\n") + "\n")?;
    fs::write(out_dir.join("keys.yaml"), keys_text(&keys)?)?;
    Ok(())
}
