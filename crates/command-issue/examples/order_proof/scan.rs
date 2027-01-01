use crate::deploy::{sign_as, with_slot, FORGED_SEQUENCE};
use crate::sensitive::{last_of, refusal_of};
use crate::types::KeyEdit;
use agent_command::model::KeyClass;
use arc_swap::ArcSwap;
use command_issue::issue::{role_of, IssueAction};
use command_issue::key::{Pair, Role};
use command_issue::order::{pair_for, OrderIssuer};
use std::error::Error;
use std::io::Write;


const SCANNED: &str = "/srv/a.bin";


const BAD_PATHS: [&str; 10] = [
    "/",
    "relative",
    "/a/../b",
    "/a\nb",
    "/a\u{202E}b",
    "   ",
    "C:",
    "C:a",
    "\\\\host\\share",
    "C:\\con",
];


const KEY_EDITS: [(&str, KeyEdit); 3] = [
    ("also scoped to update", |key| {
        key.actions.iter_mut().for_each(|names| {
            names.insert("update".to_owned());
        });
    }),
    ("without a list", |key| key.actions = None),
    ("of class routine", |key| key.class = KeyClass::Routine),
];


pub fn scan_action(path: &str) -> IssueAction {
    IssueAction::AvScan { path: path.to_owned() }
}


fn is_scan(action: &IssueAction) -> bool {
    matches!(action, IssueAction::AvScan { .. })
}


/// Every misuse of the scan slot on the real database: each must be refused and the sequence row must not move.
pub async fn report_scan_refusals(
    issuer: &OrderIssuer<'_>,
    agent: &str,
    actions: &[IssueAction],
    report: &mut dyn Write,
) -> Result<(), Box<dyn Error>> {
    let before = last_of(issuer.client, agent).await?;
    let scan_pair = pair_for(issuer, Role::AvScan)?;
    let scan_holder = ArcSwap::new(scan_pair.clone());
    for action in actions.iter().filter(|action| !is_scan(action)) {
        let role = role_of(action);
        let other = pair_for(issuer, role)?;
        let own_id = ArcSwap::new(other.clone());
        let as_scan = ArcSwap::from_pointee(Pair {
            key_id: scan_pair.key_id.clone(),
            ..other.as_ref().clone()
        });
        let own = refusal_of(&with_slot(issuer, Role::AvScan, &own_id), agent, scan_action(SCANNED)).await?;
        let seed = refusal_of(&with_slot(issuer, Role::AvScan, &as_scan), agent, scan_action(SCANNED)).await?;
        let elsewhere = refusal_of(&with_slot(issuer, role, &scan_holder), agent, action.clone()).await?;
        writeln!(report, "{role:?} pair in the scan slot: {own:?}; its seed under the scan id: {seed:?}")?;
        writeln!(report, "scan pair in the {role:?} slot: {elsewhere:?}")?;
    }
    for (words, edit) in KEY_EDITS {
        let mut keys = issuer.keys.clone();
        edit(keys.keys.get_mut(&scan_pair.key_id).ok_or("no scan key")?);
        let refused = refusal_of(&OrderIssuer { keys: &keys, ..*issuer }, agent, scan_action(SCANNED)).await?;
        writeln!(report, "scan key {words}: {refused:?}")?;
    }
    for path in BAD_PATHS {
        let refused = refusal_of(issuer, agent, scan_action(path)).await?;
        writeln!(report, "scan path {path:?}: {refused:?}")?;
    }
    let absent = refusal_of(&OrderIssuer { av_scan: None, ..*issuer }, agent, scan_action(SCANNED)).await?;
    writeln!(report, "absent scan slot, every other slot full: {absent:?}")?;
    let after = last_of(issuer.client, agent).await?;
    writeln!(report, "scan refusals: sensitive last before={before} after={after}")?;
    Ok(())
}


/// A scan under each other key, then each other action under the scan key, as an attacker holding one key would sign them.
pub fn forged_scans(issuer: &OrderIssuer<'_>, agent: &str, actions: &[IssueAction]) -> Result<Vec<String>, Box<dyn Error>> {
    let scan_pair = pair_for(issuer, Role::AvScan)?;
    let others: Vec<&IssueAction> = actions.iter().filter(|action| !is_scan(action)).collect();
    let under_others = others.iter().map(|action| {
        let role = role_of(action);
        sign_as(pair_for(issuer, role)?.as_ref(), role, agent, &scan_action(SCANNED), FORGED_SEQUENCE)
    });
    let under_scan = others
        .iter()
        .map(|action| sign_as(&scan_pair, Role::AvScan, agent, action, FORGED_SEQUENCE));
    under_others.chain(under_scan).collect()
}
