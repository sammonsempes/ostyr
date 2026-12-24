use crate::model::{Position, PullCounts};
use crate::unsettled::{forget_above, note_back, take_oldest, take_settled};
use std::sync::atomic::Ordering;
use tracing::{info, warn};


/// No position on the bus yet: stream sequences start at 1.
pub const NO_SEQUENCE: u64 = 0;


/// The holes kept while the bus may still deliver what is in them; one more is counted lost at once.
pub const MAX_SUSPECTED: usize = 64;


/// Adds a loss to the counts, with the sequence after it; a count of zero is no loss.
pub fn count_hole(pulls: &PullCounts, count: u64, after: u64) {
    if count > 0 {
        pulls.lost.update(Ordering::SeqCst, Ordering::SeqCst, |held| held.saturating_add(count));
        pulls
            .lost_total
            .update(Ordering::SeqCst, Ordering::SeqCst, |held| held.saturating_add(count));
        pulls.lost_before.store(after, Ordering::SeqCst);
    }
}


/// How many sequences these holes hold.
pub fn missing(holes: &[(u64, u64)]) -> u64 {
    holes
        .iter()
        .fold(0, |sum: u64, (first, last)| sum.saturating_add((last - first).saturating_add(1)))
}


/// Counts these holes, in ascending order, as lost.
pub fn count_holes(pulls: &PullCounts, holes: &[(u64, u64)]) {
    let after = holes.last().map_or(NO_SEQUENCE, |(_, last)| last.saturating_add(1));
    count_hole(pulls, missing(holes), after);
}


/// Keeps a hole as suspected; an empty one is none.
pub fn suspect(position: &mut Position, first: u64, last: u64) {
    if first <= last {
        position.suspected.push((first, last));
    }
}


/// What is left of a hole once the arrived sequences, in ascending order, are taken out of it.
pub fn without_arrivals((first, last): (u64, u64), arrived: &[u64]) -> Vec<(u64, u64)> {
    let inside = arrived.iter().copied().filter(|sequence| (first..=last).contains(sequence));
    let (mut left, next) = inside.fold((Vec::new(), first), |(mut found, expected), sequence| {
        if sequence > expected {
            found.push((expected, sequence - 1));
        }
        (found, sequence.saturating_add(1))
    });
    if next <= last {
        left.push((next, last));
    }
    left
}


/// The holes past the bound are counted lost at once, loudly, though the bus might still deliver some of them.
pub fn bound_suspected(position: &mut Position, pulls: &PullCounts) {
    if position.suspected.len() > MAX_SUSPECTED {
        let extra = position.suspected.split_off(MAX_SUSPECTED);
        let (holes, count) = (extra.len(), missing(&extra));
        warn!(holes, count, "too many suspected holes on the bus, counted lost unchecked");
        count_holes(pulls, &extra);
    }
}


/// The sequences of one pull: what is missing since the highest seen is suspected, and what arrives leaves the hole it was in.
pub fn note_arrivals(position: &mut Position, pulls: &PullCounts, mut sequences: Vec<u64>) {
    sequences.sort_unstable();
    note_back(&mut position.unsettled, &sequences);
    if let (Some(lowest), Some(top)) = (sequences.first(), sequences.last()) {
        let start = if position.highest == NO_SEQUENCE {
            *lowest
        } else {
            position.highest.saturating_add(1)
        };
        suspect(position, start, *top);
        position.highest = position.highest.max(*top);
        let holes = std::mem::take(&mut position.suspected);
        position.suspected = holes.into_iter().flat_map(|hole| without_arrivals(hole, &sequences)).collect();
        bound_suspected(position, pulls);
    }
}


/// Takes the server's position as the new start: what it delivered past ours is suspected, it went to a pull that failed or was dropped.
pub fn start_position(position: &mut Position, pulls: &PullCounts, delivered: u64) {
    let seen = std::mem::replace(&mut position.highest, delivered);
    if delivered < seen {
        let handed_back = forget_above(&mut position.unsettled, delivered);
        let unchecked = missing(&std::mem::take(&mut position.suspected)).saturating_add(handed_back);
        warn!(seen, delivered, unchecked, "the bus stream restarted below the last sequence read");
    } else if seen != NO_SEQUENCE {
        suspect(position, seen.saturating_add(1), delivered);
        bound_suspected(position, pulls);
    } else if delivered == NO_SEQUENCE {
        info!("first start on this durable, events dropped before it are not counted");
    }
}


/// Counts single sequences, in ascending order, as lost, with the holes found lost at the same time.
pub fn count_with_singles(pulls: &PullCounts, holes: Vec<(u64, u64)>, singles: &[u64]) {
    let mut every: Vec<(u64, u64)> = singles.iter().map(|sequence| (*sequence, *sequence)).chain(holes).collect();
    every.sort_unstable();
    count_holes(pulls, &every);
}


/// Nothing outstanding means nothing to ask the bus.
pub fn is_waiting(position: &Position) -> bool {
    !position.suspected.is_empty() || !position.unsettled.handed_back.is_empty()
}


/// The events handed back past the bound are counted lost at once, the oldest first, loudly, though the bus might still deliver some of them.
pub fn bound_handed_back(position: &mut Position, pulls: &PullCounts, limit: usize) {
    let oldest = take_oldest(&mut position.unsettled, limit);
    if !oldest.is_empty() {
        let count = oldest.len();
        warn!(count, limit, "too many events handed back to the bus, the oldest counted lost unchecked");
        count_with_singles(pulls, Vec::new(), &oldest);
    }
}


/// What lies wholly at or below the acknowledgement floor is a loss: a message of it still on the bus and not acknowledged would hold the floor below it.
pub fn confirm_holes(position: &mut Position, pulls: &PullCounts, floor: u64) {
    let (settled, open): (Vec<_>, Vec<_>) = std::mem::take(&mut position.suspected).into_iter().partition(|(_, last)| *last <= floor);
    position.suspected = open;
    let refused = take_settled(&mut position.unsettled, floor);
    if !refused.is_empty() {
        let count = refused.len();
        warn!(count, "events handed back to the bus were dropped before they were stored");
    }
    count_with_singles(pulls, settled, &refused);
}
