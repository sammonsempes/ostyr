use crate::types::Sent;
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use arc_swap::ArcSwap;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{issue_order, Order, OrderIssuer, MAX_ORDER_BYTES};
use command_issue::types::{HookFn, PublishFuture};
use core_pg::connect::connect;
use core_pg::settings::load_settings;
use ed25519_dalek::SigningKey;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{stdout, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};


const USAGE: &str = "usage: order_proof <pg-settings.yaml> init | concurrent <connections> <total> <agent> [shell] | crash <agent> [shell] | next <agent> | sensitive <agent> <out-dir>";


const TENANT: &str = "lab";


const KEY_ID: &str = "routine-lab";


const SEED: [u8; 32] = [9; 32];


const SHELL_SEED: [u8; 32] = [24; 32];


const SHELL_KEY_ID: &str = "shell-lab";


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE_SECONDS: u32 = 120;


const DEADLINE: Duration = Duration::from_secs(30);


const ONE_DAY: u64 = 86_400;


const MIGRATION: &str = include_str!("../../migrations/command_issue_0001.sql");


fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


fn pair() -> Pair {
    let signing_key = SigningKey::from_bytes(&SEED);
    Pair {
        key_id: KEY_ID.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    }
}


fn shell_pair() -> Pair {
    let signing_key = SigningKey::from_bytes(&SHELL_SEED);
    Pair {
        key_id: SHELL_KEY_ID.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    }
}


fn action_for(shell: bool) -> IssueAction {
    if shell {
        IssueAction::OpenShell {
            session_id: "shell-session-1".to_owned(),
            asset: "srv-1".to_owned(),
            ticket: "CHG-100".to_owned(),
            requester: "alice".to_owned(),
            approvers: vec!["bob".to_owned()],
            max_seconds: SHELL_SECONDS,
            idle_seconds: SHELL_IDLE_SECONDS,
        }
    } else {
        IssueAction::Ping
    }
}


fn class_word(shell: bool) -> &'static str {
    if shell {
        "sensitive"
    } else {
        "routine"
    }
}


fn keys_for(pair: &Pair) -> TrustedKeys {
    let key = TrustedKey {
        class: KeyClass::Routine,
        public_key: pair.public_key,
        not_before: 0,
        not_after: now_seconds() + ONE_DAY,
        revoked: false,
        actions: Some(BTreeSet::from(["ping".to_owned(), "collect_status".to_owned()])),
    };
    let shell = shell_pair();
    let shell_key = TrustedKey {
        class: KeyClass::Sensitive,
        public_key: shell.public_key,
        not_before: 0,
        not_after: now_seconds() + ONE_DAY,
        revoked: false,
        actions: Some(BTreeSet::from(["open_shell".to_owned()])),
    };
    TrustedKeys {
        keys: BTreeMap::from([(KEY_ID.to_owned(), key), (SHELL_KEY_ID.to_owned(), shell_key)]),
    }
}


fn recording(shared: &Sent) -> impl Fn(Order) -> PublishFuture + Send + Sync {
    let sent = Arc::clone(shared);
    move |order: Order| {
        sent.lock().unwrap_or_else(PoisonError::into_inner).push(order.message_id);
        Box::pin(async { Ok(()) })
    }
}


fn aborting(_order: Order) -> PublishFuture {
    std::process::abort()
}


async fn issue_many(settings: PathBuf, agent: String, count: u64, sent: Sent, shell: bool) -> Result<Vec<u64>, Box<dyn Error + Send + Sync>> {
    let client = connect(&load_settings(&settings)?).await?;
    let pairs = ArcSwap::from_pointee(pair());
    let shell_slot = ArcSwap::from_pointee(shell_pair());
    let keys = keys_for(&pairs.load());
    let refusals = AtomicU64::new(0);
    let clock = now_seconds;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let publish = recording(&sent);
    let issuer = OrderIssuer {
        client: &client,
        keys: &keys,
        pairs: &pairs,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&shell_slot),
        limits: Limits::default(),
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: DEADLINE,
        clock: &clock,
        before_publish: hook,
        publish: &publish,
        agent_limit_refusals: &refusals,
    };
    let request = IssueRequest {
        tenant: TENANT,
        agent_id: &agent,
        action: action_for(shell),
    };
    let mut numbers = Vec::new();
    for _round in 0..count {
        numbers.push(issue_order(&issuer, &request).await?.sequence);
    }
    Ok(numbers)
}


async fn concurrent(settings: &Path, connections: u64, total: u64, agent: &str, shell: bool) -> Result<(), Box<dyn Error>> {
    let sent: Sent = Arc::new(Mutex::new(Vec::new()));
    let tasks: Vec<_> = (0..connections)
        .map(|index| {
            let count = total / connections + u64::from(index < total % connections);
            tokio::spawn(issue_many(settings.to_owned(), agent.to_owned(), count, Arc::clone(&sent), shell))
        })
        .collect();
    let mut issued = Vec::new();
    for task in tasks {
        issued.extend(task.await?.map_err(|error| error.to_string())?);
    }
    let order = sent.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let expected: Vec<String> = (1..=total)
        .map(|sequence| format!("{TENANT}:{agent}:{}:{sequence}", class_word(shell)))
        .collect();
    let mut sorted = issued.clone();
    sorted.sort_unstable();
    let unique: BTreeSet<u64> = issued.iter().copied().collect();
    let mut out = stdout();
    writeln!(
        out,
        "issued={} unique={} sorted_is_1_to_total={}",
        issued.len(),
        unique.len(),
        sorted == (1..=total).collect::<Vec<u64>>()
    )?;
    writeln!(out, "publish_order_equals_sequence_order={}", order == expected)?;
    writeln!(out, "first_published={:?} last_published={:?}", order.first(), order.last())?;
    Ok(())
}


async fn crash(settings: &Path, agent: &str, shell: bool) -> Result<(), Box<dyn Error>> {
    let client = connect(&load_settings(settings)?).await?;
    let pairs = ArcSwap::from_pointee(pair());
    let shell_slot = ArcSwap::from_pointee(shell_pair());
    let keys = keys_for(&pairs.load());
    let refusals = AtomicU64::new(0);
    let clock = now_seconds;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let issuer = OrderIssuer {
        client: &client,
        keys: &keys,
        pairs: &pairs,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&shell_slot),
        limits: Limits::default(),
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: DEADLINE,
        clock: &clock,
        before_publish: hook,
        publish: &aborting,
        agent_limit_refusals: &refusals,
    };
    let request = IssueRequest {
        tenant: TENANT,
        agent_id: agent,
        action: action_for(shell),
    };
    issue_order(&issuer, &request).await?;
    Ok(())
}


async fn init(settings: &Path) -> Result<(), Box<dyn Error>> {
    let client = connect(&load_settings(settings)?).await?;
    client.batch_execute(MIGRATION).await?;
    Ok(())
}


pub async fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let mut out = stdout();
    match words.as_slice() {
        [settings, "init"] => init(Path::new(settings)).await,
        [settings, "concurrent", connections, total, agent] => {
            concurrent(Path::new(settings), connections.parse()?, total.parse()?, agent, false).await
        }
        [settings, "concurrent", connections, total, agent, "shell"] => {
            concurrent(Path::new(settings), connections.parse()?, total.parse()?, agent, true).await
        }
        [settings, "sensitive", agent, out_dir] => crate::sensitive::issue_sensitive(Path::new(settings), agent, Path::new(out_dir)).await,
        [settings, "crash", agent] => crash(Path::new(settings), agent, false).await,
        [settings, "crash", agent, "shell"] => crash(Path::new(settings), agent, true).await,
        [settings, "next", agent] => {
            let numbers = issue_many(PathBuf::from(settings), (*agent).to_owned(), 1, Arc::new(Mutex::new(Vec::new())), false)
                .await
                .map_err(|error| error.to_string())?;
            writeln!(out, "next_sequence={numbers:?}")?;
            Ok(())
        }
        _ => {
            writeln!(out, "{USAGE}")?;
            Ok(())
        }
    }
}
