use crate::model::{AckAction, Delivery, Unsettled};
use crate::types::AckToken;
use std::collections::BTreeSet;


/// A message that arrives again is no longer waiting at the bus.
pub fn note_back(unsettled: &mut Unsettled, sequences: &[u64]) {
    sequences.iter().for_each(|sequence| {
        unsettled.handed_back.remove(sequence);
    });
}


/// The deliveries given to the pipeline are in flight, the latest token of a sequence speaks for it.
pub fn note_given(unsettled: &mut Unsettled, deliveries: &[Delivery]) {
    deliveries
        .iter()
        .filter_map(|delivery| delivery.stream_sequence.map(|sequence| (delivery.token, sequence)))
        .for_each(|(token, sequence)| {
            unsettled.given.insert(token, sequence);
            unsettled.holders.insert(sequence, token);
        });
}


/// The pipeline's answer decides, not the bus's: an acknowledged event is stored or dead-lettered even if the bus never heard it, a refused one is not.
pub fn note_answer(unsettled: &mut Unsettled, token: AckToken, action: AckAction) {
    if let Some(sequence) = unsettled.given.remove(&token) {
        let speaks = unsettled.holders.get(&sequence) == Some(&token);
        if action == AckAction::Ack || speaks {
            unsettled.holders.remove(&sequence);
        }
        if action == AckAction::Ack {
            unsettled.handed_back.remove(&sequence);
        } else if speaks {
            unsettled.handed_back.insert(sequence);
        }
    }
}


/// Takes out what was handed back and lies at or below the floor: a message of it still on the bus would hold the floor below it.
pub fn take_settled(unsettled: &mut Unsettled, floor: u64) -> Vec<u64> {
    let (settled, open): (BTreeSet<u64>, BTreeSet<u64>) = std::mem::take(&mut unsettled.handed_back)
        .into_iter()
        .partition(|sequence| *sequence <= floor);
    unsettled.handed_back = open;
    settled.into_iter().collect()
}


/// Takes out the oldest of what was handed back, down to `limit`.
pub fn take_oldest(unsettled: &mut Unsettled, limit: usize) -> Vec<u64> {
    let extra = unsettled.handed_back.len().saturating_sub(limit);
    let oldest: Vec<u64> = unsettled.handed_back.iter().copied().take(extra).collect();
    note_back(unsettled, &oldest);
    oldest
}


/// Forgets the sequences above the position of a bus that restarted below them: it numbers them anew. Returns how many were handed back.
pub fn forget_above(unsettled: &mut Unsettled, delivered: u64) -> u64 {
    let before = unsettled.handed_back.len();
    unsettled.given.retain(|_, sequence| *sequence <= delivered);
    unsettled.holders.retain(|sequence, _| *sequence <= delivered);
    unsettled.handed_back.retain(|sequence| *sequence <= delivered);
    (before - unsettled.handed_back.len()) as u64
}
