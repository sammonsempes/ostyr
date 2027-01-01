use crate::proof::{deploy_action, now_seconds};
use crate::sensitive::{last_of, refusal_of, TENANT};
use agent_command::model::{Command, TrustedKeys};
use agent_command::sign::{memory_signer, new_nonce, os_random, sign_command};
use arc_swap::ArcSwap;
use command_issue::issue::{action_of, IssueAction};
use command_issue::key::{class_of, lifetime_of, Pair, Role};
use command_issue::order::{pair_for, OrderIssuer};
use data_encoding::HEXLOWER;
use std::error::Error;
use std::io::Write;


const OTHER_ROLES: [Role; 6] = [Role::Routine, Role::Release, Role::Policy, Role::Desktop, Role::Shell, Role::AvScan];


/// Far above the sequences the run issued, inside the agent's advance cap: only the key can refuse these.
pub const FORGED_SEQUENCE: u64 = 500;


fn with_deploy<'a>(issuer: &OrderIssuer<'a>, deploy: Option<&'a ArcSwap<Pair>>, keys: &'a TrustedKeys) -> OrderIssuer<'a> {
    OrderIssuer { deploy, keys, ..*issuer }
}


pub fn with_slot<'a>(issuer: &OrderIssuer<'a>, role: Role, holder: &'a ArcSwap<Pair>) -> OrderIssuer<'a> {
    match role {
        Role::Routine => OrderIssuer { pairs: holder, ..*issuer },
        Role::Release => OrderIssuer {
            release: Some(holder),
            ..*issuer
        },
        Role::Policy => OrderIssuer {
            policy: Some(holder),
            ..*issuer
        },
        Role::Desktop => OrderIssuer {
            desktop: Some(holder),
            ..*issuer
        },
        Role::Shell => OrderIssuer {
            shell: Some(holder),
            ..*issuer
        },
        Role::Deploy => OrderIssuer {
            deploy: Some(holder),
            ..*issuer
        },
        Role::AvScan => OrderIssuer {
            av_scan: Some(holder),
            ..*issuer
        },
    }
}


/// Every misuse of the deploy slot on the real database: each must be refused and the sequence row must not move.
pub async fn report_refusals(issuer: &OrderIssuer<'_>, agent: &str, actions: &[IssueAction], report: &mut dyn Write) -> Result<(), Box<dyn Error>> {
    let before = last_of(issuer.client, agent).await?;
    let deploy_pair = pair_for(issuer, Role::Deploy)?;
    let deploy_holder = ArcSwap::new(deploy_pair.clone());
    for (role, action) in OTHER_ROLES.into_iter().zip(actions) {
        let other = pair_for(issuer, role)?;
        let own_id = ArcSwap::new(other.clone());
        let as_deploy = ArcSwap::from_pointee(Pair {
            key_id: deploy_pair.key_id.clone(),
            ..other.as_ref().clone()
        });
        let own = refusal_of(&with_deploy(issuer, Some(&own_id), issuer.keys), agent, deploy_action("nginx")).await?;
        let seed = refusal_of(&with_deploy(issuer, Some(&as_deploy), issuer.keys), agent, deploy_action("nginx")).await?;
        let elsewhere = refusal_of(&with_slot(issuer, role, &deploy_holder), agent, action.clone()).await?;
        writeln!(
            report,
            "{role:?} pair in the deploy slot: {own:?}; its seed under the deploy id: {seed:?}"
        )?;
        writeln!(report, "deploy pair in the {role:?} slot: {elsewhere:?}")?;
    }
    let absent = refusal_of(&with_deploy(issuer, None, issuer.keys), agent, deploy_action("nginx")).await?;
    writeln!(report, "absent deploy slot: {absent:?}")?;
    let mut wider = issuer.keys.clone();
    wider
        .keys
        .get_mut(&deploy_pair.key_id)
        .and_then(|key| key.actions.as_mut())
        .ok_or("no deploy key")?
        .insert("scan".to_owned());
    let two_actions = refusal_of(&with_deploy(issuer, issuer.deploy, &wider), agent, deploy_action("nginx")).await?;
    writeln!(report, "deploy key also scoped to scan: {two_actions:?}")?;
    let mut ending = issuer.keys.clone();
    ending.keys.get_mut(&deploy_pair.key_id).ok_or("no deploy key")?.not_after = now_seconds() + lifetime_of(Role::Deploy) - 1;
    let expiring = refusal_of(&with_deploy(issuer, issuer.deploy, &ending), agent, deploy_action("nginx")).await?;
    writeln!(report, "deploy key ending before the order: {expiring:?}")?;
    for package in ["--allow-downgrades", "-o", "nginx-", "./nginx.deb", "nginx;id"] {
        let payload = refusal_of(issuer, agent, deploy_action(package)).await?;
        writeln!(report, "package {package}: {payload:?}")?;
    }
    let after = last_of(issuer.client, agent).await?;
    writeln!(report, "deploy refusals: sensitive last before={before} after={after}")?;
    Ok(())
}


pub fn sign_as(pair: &Pair, role: Role, agent: &str, action: &IssueAction, sequence: u64) -> Result<String, Box<dyn Error>> {
    let now = now_seconds();
    let command = Command {
        key_id: pair.key_id.clone(),
        key_class: class_of(role),
        agent_id: agent.to_owned(),
        tenant: TENANT.to_owned(),
        issued_at: now,
        expires_at: now + lifetime_of(role),
        sequence,
        nonce: new_nonce(os_random)?,
        action: action_of(action),
    };
    let signer = memory_signer(pair.signing_key.clone());
    Ok(HEXLOWER.encode(&sign_command(&command, &pair.key_id, signer.as_ref())?))
}


/// A deploy order under each other key, then each other action under the deploy key, as an attacker holding one key would sign them.
pub fn forged_orders(issuer: &OrderIssuer<'_>, agent: &str, actions: &[IssueAction]) -> Result<Vec<String>, Box<dyn Error>> {
    let deploy_pair = pair_for(issuer, Role::Deploy)?;
    let mut lines = Vec::new();
    for role in OTHER_ROLES {
        lines.push(sign_as(
            pair_for(issuer, role)?.as_ref(),
            role,
            agent,
            &deploy_action("nginx"),
            FORGED_SEQUENCE,
        )?);
    }
    for action in actions {
        lines.push(sign_as(&deploy_pair, Role::Deploy, agent, action, FORGED_SEQUENCE)?);
    }
    Ok(lines)
}
