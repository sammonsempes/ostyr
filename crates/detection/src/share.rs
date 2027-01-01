use crate::model::{AlertRecord, BatchCut, CutNames, MAX_CUT_NAMES, NO_AGENT};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};


/// The place of each key among the equal ones, from 0, in the order given.
pub fn places<Key: Ord>(keys: impl Iterator<Item = Key>) -> Vec<usize> {
    keys.scan(BTreeMap::new(), |seen, key| {
        let count = seen.entry(key).or_insert(0);
        let place = *count;
        *count += 1;
        Some(place)
    })
    .collect()
}


/// The positions kept and how many are past a share: each agent takes the first alert of each rule, then the second of each; the batch takes the agents in turn the same way.
pub fn chosen(records: &[AlertRecord], share: usize, total: usize) -> (BTreeSet<usize>, usize) {
    let turns = places(records.iter().map(|record| (&record.agent_id, &record.rule_id)));
    let mut by_rule: Vec<(usize, usize, &AlertRecord)> = turns
        .into_iter()
        .zip(records)
        .enumerate()
        .map(|(position, (turn, record))| (turn, position, record))
        .collect();
    by_rule.sort_by_key(|(turn, position, _)| (*turn, *position));
    let ranks = places(by_rule.iter().map(|(_, _, record)| &record.agent_id));
    let mut by_agent: Vec<(usize, usize)> = ranks
        .into_iter()
        .zip(&by_rule)
        .filter(|(rank, _)| *rank < share)
        .map(|(rank, (_, position, _))| (rank, *position))
        .collect();
    by_agent.sort_unstable();
    let over_share = records.len() - by_agent.len();
    (by_agent.into_iter().take(total).map(|(_, position)| position).collect(), over_share)
}


/// The records kept, in the order found, and what was refused, so an agent that floods a batch loses its own alerts, never another's.
pub fn share_out(records: Vec<AlertRecord>, share: usize, total: usize) -> (Vec<AlertRecord>, BatchCut) {
    let (positions, over_share) = chosen(&records, share, total);
    let over_total = records.len() - positions.len() - over_share;
    let (kept, refused): (Vec<_>, Vec<_>) = records.into_iter().enumerate().partition(|(position, _)| positions.contains(position));
    let agents = refused.into_iter().fold(BTreeMap::new(), |mut counts, (_, record)| {
        *counts.entry(record.agent_id).or_insert(0) += 1;
        counts
    });
    let cut = BatchCut {
        over_share,
        over_total,
        agents,
    };
    (kept.into_iter().map(|(_, record)| record).collect(), cut)
}


/// At most `MAX_CUT_NAMES` agents, the largest loss first, then the number of the others and of their alerts.
pub fn names_of(cut: &BatchCut) -> CutNames {
    let mut counts: Vec<(&Option<String>, usize)> = cut.agents.iter().map(|(agent_id, count)| (agent_id, *count)).collect();
    counts.sort_by_key(|(agent_id, count)| (Reverse(*count), *agent_id));
    let others: Vec<usize> = counts.iter().skip(MAX_CUT_NAMES).map(|(_, count)| *count).collect();
    let named: Vec<String> = counts
        .iter()
        .take(MAX_CUT_NAMES)
        .map(|(agent_id, count)| format!("{}={count}", agent_id.as_deref().unwrap_or(NO_AGENT)))
        .collect();
    CutNames {
        named: named.join(", "),
        other_agents: others.len(),
        other_alerts: others.iter().sum(),
    }
}
