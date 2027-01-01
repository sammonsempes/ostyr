use crate::scan::scan_action;
use crate::types::{Kind, Sent, Slots};
use agent_command::model::{KeyClass, PackageManager, TrustedKey, TrustedKeys};
use agent_command::sign::os_random;
use arc_swap::ArcSwap;
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::{Limits, SEED_BYTES};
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


const USAGE: &str = "usage: order_proof <pg-settings.yaml> init | concurrent <connections> <total> <agent> [shell|deploy|scan] | \
    crash <agent> [shell|deploy|scan] | next <agent> | sensitive <agent> <out-dir> | confirm raise <tenant> <deadline-seconds> (answers on stdin) | confirm parallel <agent> <connections> <rounds>";


const TENANT: &str = "lab";


const KEY_ID: &str = "routine-lab";


const SHELL_KEY_ID: &str = "shell-lab";


const DEPLOY_KEY_ID: &str = "deploy-lab";


const SCAN_KEY_ID: &str = "scan-lab";


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE_SECONDS: u32 = 120;


const DEPLOY_SETTLE_SECONDS: u32 = 30;


const DEADLINE: Duration = Duration::from_secs(30);


const ONE_DAY: u64 = 86_400;


const MIGRATION: &str = include_str!("../../migrations/command_issue_0001.sql");


pub fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// A pair drawn for this run only; its seed is never written nor printed.
pub fn fresh_pair(id: &str) -> Result<Pair, Box<dyn Error>> {
    let mut seed = [0; SEED_BYTES];
    os_random(&mut seed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    Ok(Pair {
        key_id: id.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    })
}


fn new_slots() -> Result<Slots, Box<dyn Error>> {
    let routine = fresh_pair(KEY_ID)?;
    let shell = fresh_pair(SHELL_KEY_ID)?;
    let deploy = fresh_pair(DEPLOY_KEY_ID)?;
    let scan = fresh_pair(SCAN_KEY_ID)?;
    let keys = TrustedKeys {
        keys: BTreeMap::from([
            (KEY_ID.to_owned(), key_of(&routine, KeyClass::Routine, &["ping", "collect_status"])),
            (SHELL_KEY_ID.to_owned(), key_of(&shell, KeyClass::Sensitive, &["open_shell"])),
            (DEPLOY_KEY_ID.to_owned(), key_of(&deploy, KeyClass::Sensitive, &["deploy_package"])),
            (SCAN_KEY_ID.to_owned(), key_of(&scan, KeyClass::Sensitive, &["av_scan"])),
        ]),
    };
    Ok(Slots {
        keys,
        routine: ArcSwap::from_pointee(routine),
        shell: ArcSwap::from_pointee(shell),
        deploy: ArcSwap::from_pointee(deploy),
        av_scan: ArcSwap::from_pointee(scan),
    })
}


pub fn deploy_action(package: &str) -> IssueAction {
    IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: package.to_owned(),
        version: "1.24.0-2ubuntu7.5".to_owned(),
        service: Some("nginx.service".to_owned()),
        settle_seconds: DEPLOY_SETTLE_SECONDS,
    }
}


fn action_for(kind: Kind) -> IssueAction {
    match kind {
        Kind::Ping => IssueAction::Ping,
        Kind::Deploy => deploy_action("nginx"),
        Kind::Scan => scan_action("C:\\"),
        Kind::Shell => IssueAction::OpenShell {
            session_id: "shell-session-1".to_owned(),
            asset: "srv-1".to_owned(),
            ticket: "CHG-100".to_owned(),
            requester: "alice".to_owned(),
            approvers: vec!["bob".to_owned()],
            max_seconds: SHELL_SECONDS,
            idle_seconds: SHELL_IDLE_SECONDS,
        },
    }
}


fn class_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Ping => "routine",
        Kind::Shell | Kind::Deploy | Kind::Scan => "sensitive",
    }
}


fn kind_of(word: &str) -> Result<Kind, Box<dyn Error>> {
    match word {
        "shell" => Ok(Kind::Shell),
        "deploy" => Ok(Kind::Deploy),
        "scan" => Ok(Kind::Scan),
        _ => Err(USAGE.into()),
    }
}


pub fn key_of(pair: &Pair, class: KeyClass, actions: &[&str]) -> TrustedKey {
    TrustedKey {
        class,
        public_key: pair.public_key,
        not_before: 0,
        not_after: now_seconds() + ONE_DAY,
        revoked: false,
        actions: Some(actions.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()),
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


async fn issue_many(
    settings: PathBuf,
    agent: String,
    count: u64,
    sent: Sent,
    kind: Kind,
    slots: Arc<Slots>,
) -> Result<Vec<u64>, Box<dyn Error + Send + Sync>> {
    let client = connect(&load_settings(&settings)?).await?;
    let refusals = AtomicU64::new(0);
    let clock = now_seconds;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let publish = recording(&sent);
    let issuer = OrderIssuer {
        client: &client,
        keys: &slots.keys,
        pairs: &slots.routine,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&slots.shell),
        deploy: Some(&slots.deploy),
        av_scan: Some(&slots.av_scan),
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
        action: action_for(kind),
    };
    let mut numbers = Vec::new();
    for _round in 0..count {
        numbers.push(issue_order(&issuer, &request).await?.sequence);
    }
    Ok(numbers)
}


/// `count` pings, one after the other, on one connection of its own.
pub async fn issue_once(settings: PathBuf, agent: String, count: u64, slots: Arc<Slots>) -> Result<Vec<u64>, Box<dyn Error + Send + Sync>> {
    issue_many(settings, agent, count, Arc::new(Mutex::new(Vec::new())), Kind::Ping, slots).await
}


async fn concurrent(settings: &Path, connections: u64, total: u64, agent: &str, kind: Kind) -> Result<(), Box<dyn Error>> {
    let sent: Sent = Arc::new(Mutex::new(Vec::new()));
    let slots = Arc::new(new_slots()?);
    let tasks: Vec<_> = (0..connections)
        .map(|index| {
            let count = total / connections + u64::from(index < total % connections);
            tokio::spawn(issue_many(
                settings.to_owned(),
                agent.to_owned(),
                count,
                Arc::clone(&sent),
                kind,
                Arc::clone(&slots),
            ))
        })
        .collect();
    let mut issued = Vec::new();
    for task in tasks {
        issued.extend(task.await?.map_err(|error| error.to_string())?);
    }
    let order = sent.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let expected: Vec<String> = (1..=total)
        .map(|sequence| format!("{TENANT}:{agent}:{}:{sequence}", class_word(kind)))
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


async fn crash(settings: &Path, agent: &str, kind: Kind) -> Result<(), Box<dyn Error>> {
    let client = connect(&load_settings(settings)?).await?;
    let slots = new_slots()?;
    let refusals = AtomicU64::new(0);
    let clock = now_seconds;
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let issuer = OrderIssuer {
        client: &client,
        keys: &slots.keys,
        pairs: &slots.routine,
        release: None,
        policy: None,
        desktop: None,
        shell: Some(&slots.shell),
        deploy: Some(&slots.deploy),
        av_scan: Some(&slots.av_scan),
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
        action: action_for(kind),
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
            concurrent(Path::new(settings), connections.parse()?, total.parse()?, agent, Kind::Ping).await
        }
        [settings, "concurrent", connections, total, agent, word] => {
            concurrent(Path::new(settings), connections.parse()?, total.parse()?, agent, kind_of(word)?).await
        }
        [settings, "sensitive", agent, out_dir] => crate::sensitive::issue_sensitive(Path::new(settings), agent, Path::new(out_dir)).await,
        [settings, "crash", agent] => crash(Path::new(settings), agent, Kind::Ping).await,
        [settings, "crash", agent, word] => crash(Path::new(settings), agent, kind_of(word)?).await,
        [settings, "confirm", "raise", tenant, deadline] => crate::confirm::raise_from_stdin(Path::new(settings), tenant, deadline.parse()?).await,
        [settings, "confirm", "parallel", agent, connections, rounds] => {
            let slots = Arc::new(new_slots()?);
            crate::confirm::parallel(Path::new(settings), agent, connections.parse()?, rounds.parse()?, slots).await
        }
        [settings, "next", agent] => {
            let numbers = issue_once(PathBuf::from(settings), (*agent).to_owned(), 1, Arc::new(new_slots()?))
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
