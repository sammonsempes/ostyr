use crate::deploy::{forged_orders, report_refusals};
use crate::proof::{deploy_action, fresh_pair, key_of, now_seconds};
use crate::scan::{forged_scans, report_scan_refusals, scan_action};
use agent_command::keys::class_name;
use agent_command::model::{KeyClass, TrustedKeys, RELEASE_SIGNATURE_BYTES};
use agent_command::verify::action_name;
use arc_swap::ArcSwap;
use command_issue::error::IssueError;
use command_issue::issue::{action_of, IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{issue_order, Order, OrderIssuer, MAX_ORDER_BYTES};
use command_issue::types::{HookFn, PublishFuture};
use core_pg::connect::connect;
use core_pg::settings::load_settings;
use data_encoding::HEXLOWER;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as FormatWrite;
use std::fs;
use std::io::{stdout, Write};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;


pub const TENANT: &str = "lab";


/// The first actions of the run, one per role other than deploy, in the order of `OTHER_ROLES`.
const OTHER_ACTIONS: usize = 6;


const DEADLINE: Duration = Duration::from_secs(30);


const SHELL_SESSION: &str = "shell-session-1";


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE_SECONDS: u32 = 120;


const DESKTOP_SESSION: &str = "0123456789abcdef0123456789abcdef";


const DESKTOP_SECONDS: u32 = 600;


const LAST_SQL: &str = "SELECT last FROM agent_command_sequences WHERE tenant = $1 AND agent_id = $2 AND class = 'sensitive'";


const SIGNATURE_BYTE: u8 = 0xAB;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const UPDATE_SIZE: u64 = 4_096;


const POLICY: &str = "settings:\n  interval: 30\n";


/// The same key under another key id: what a seed file placed in the wrong slot gives.
fn renamed(pair: &Pair, id: &str) -> Pair {
    Pair {
        key_id: id.to_owned(),
        ..pair.clone()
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


fn shell_action(requester: &str, max_seconds: u32) -> IssueAction {
    IssueAction::OpenShell {
        session_id: SHELL_SESSION.to_owned(),
        asset: "srv-1".to_owned(),
        ticket: "CHG-100".to_owned(),
        requester: requester.to_owned(),
        approvers: vec!["bob".to_owned()],
        max_seconds,
        idle_seconds: SHELL_IDLE_SECONDS,
    }
}


pub async fn refusal_of(issuer: &OrderIssuer<'_>, agent: &str, action: IssueAction) -> Result<IssueError, Box<dyn Error>> {
    let request = IssueRequest {
        tenant: TENANT,
        agent_id: agent,
        action,
    };
    Ok(issue_order(issuer, &request).await.err().ok_or("a refused order was signed")?)
}


pub async fn last_of(client: &tokio_postgres::Client, agent: &str) -> Result<i64, Box<dyn Error>> {
    Ok(client.query_one(LAST_SQL, &[&TENANT, &agent]).await?.try_get(0)?)
}


pub async fn issue_sensitive(settings: &Path, agent: &str, out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let client = connect(&load_settings(settings)?).await?;
    let routine = fresh_pair("routine-lab")?;
    let release = fresh_pair("release-lab")?;
    let policy = fresh_pair("policy-lab")?;
    let desktop = fresh_pair("desktop-lab")?;
    let shell = fresh_pair("shell-lab")?;
    let deploy = fresh_pair("deploy-lab")?;
    let scan = fresh_pair("scan-lab")?;
    let routine_as_desktop = renamed(&routine, "desktop-lab");
    let routine_as_shell = ArcSwap::from_pointee(renamed(&routine, "shell-lab"));
    let keys = TrustedKeys {
        keys: BTreeMap::from([
            (routine.key_id.clone(), key_of(&routine, KeyClass::Routine, &["ping", "collect_status"])),
            (release.key_id.clone(), key_of(&release, KeyClass::Sensitive, &["update"])),
            (policy.key_id.clone(), key_of(&policy, KeyClass::Sensitive, &["change_policy"])),
            (desktop.key_id.clone(), key_of(&desktop, KeyClass::Sensitive, &["open_desktop"])),
            (shell.key_id.clone(), key_of(&shell, KeyClass::Sensitive, &["open_shell"])),
            (deploy.key_id.clone(), key_of(&deploy, KeyClass::Sensitive, &["deploy_package"])),
            (scan.key_id.clone(), key_of(&scan, KeyClass::Sensitive, &["av_scan"])),
        ]),
    };
    let routine_slot = ArcSwap::from_pointee(routine);
    let release_slot = ArcSwap::from_pointee(release);
    let policy_slot = ArcSwap::from_pointee(policy);
    let desktop_slot = ArcSwap::from_pointee(desktop);
    let shell_slot = ArcSwap::from_pointee(shell);
    let deploy_slot = ArcSwap::from_pointee(deploy);
    let scan_slot = ArcSwap::from_pointee(scan);
    let swapped_slot = ArcSwap::from_pointee(routine_as_desktop);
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
        desktop: Some(&desktop_slot),
        shell: Some(&shell_slot),
        deploy: Some(&deploy_slot),
        av_scan: Some(&scan_slot),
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
        IssueAction::OpenDesktop {
            session_id: DESKTOP_SESSION.to_owned(),
            requester: "alice".to_owned(),
            max_seconds: DESKTOP_SECONDS,
        },
        shell_action("alice", SHELL_SECONDS),
        scan_action("/srv/a.bin"),
        deploy_action("nginx"),
        IssueAction::Ping,
    ];
    let mut report = stdout();
    for action in &actions {
        let request = IssueRequest {
            tenant: TENANT,
            agent_id: agent,
            action: action.clone(),
        };
        let issued = issue_order(&issuer, &request).await?;
        writeln!(report, "issued {} sequence={}", action_name(&action_of(&request.action)), issued.sequence)?;
    }
    let before = last_of(&client, agent).await?;
    let swapped = OrderIssuer {
        desktop: Some(&swapped_slot),
        ..issuer
    };
    let refused = issue_order(
        &swapped,
        &IssueRequest {
            tenant: TENANT,
            agent_id: agent,
            action: IssueAction::OpenDesktop {
                session_id: DESKTOP_SESSION.to_owned(),
                requester: "alice".to_owned(),
                max_seconds: DESKTOP_SECONDS,
            },
        },
    )
    .await
    .err()
    .ok_or("a routine seed in the desktop slot signed")?;
    let after = last_of(&client, agent).await?;
    writeln!(report, "swapped desktop slot: {refused:?} sensitive last before={before} after={after}")?;
    let shell_swapped = OrderIssuer {
        shell: Some(&routine_as_shell),
        ..swapped
    };
    let refused_shell = refusal_of(&shell_swapped, agent, shell_action("alice", SHELL_SECONDS)).await?;
    let absent = OrderIssuer {
        shell: None,
        ..shell_swapped
    };
    let refused_absent = refusal_of(&absent, agent, shell_action("alice", SHELL_SECONDS)).await?;
    let invalid = OrderIssuer {
        desktop: Some(&desktop_slot),
        shell: Some(&shell_slot),
        ..absent
    };
    let refused_dash = refusal_of(&invalid, agent, shell_action("-x", SHELL_SECONDS)).await?;
    let refused_seconds = refusal_of(&invalid, agent, shell_action("alice", 0)).await?;
    let after_shell = last_of(&client, agent).await?;
    writeln!(report, "swapped shell slot: {refused_shell:?}")?;
    writeln!(report, "absent shell slot: {refused_absent:?}")?;
    writeln!(report, "leading dash requester: {refused_dash:?}")?;
    writeln!(report, "max_seconds 0: {refused_seconds:?}")?;
    writeln!(report, "sensitive last before={after} after={after_shell}")?;
    let others = actions.get(..OTHER_ACTIONS).ok_or("too few actions")?;
    report_refusals(&invalid, agent, others, &mut report).await?;
    report_scan_refusals(&invalid, agent, &actions, &mut report).await?;
    let forged = [forged_orders(&invalid, agent, others)?, forged_scans(&invalid, agent, &actions)?].concat();
    fs::write(out_dir.join("forged.hex"), forged.join("\n") + "\n")?;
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
