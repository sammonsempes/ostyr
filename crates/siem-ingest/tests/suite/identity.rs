use siem_ingest::identity::{
    add_counts, agent_from_ids, class_position, count_refusal, counts_text, is_agent_id, is_canonical, single_id, stored_time, IdentityRefusal,
    REFUSAL_CLASSES, REFUSAL_CLASS_COUNT,
};
use siem_ingest::model::IdentityCounts;
use std::error::Error;


const LIMIT: usize = 256;


const DOUBLED: u64 = 2;


const STORED: u64 = 7;


fn ids(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}


#[test]
fn a_well_formed_id_gives_its_agent() -> Result<(), Box<dyn Error>> {
    let id = ids(&["a:agent-7_x:12:0"]);
    assert_eq!(agent_from_ids(&id, "a", LIMIT), Ok("agent-7_x"));
    let largest = ids(&["a:b:18446744073709551615:0"]);
    assert_eq!(agent_from_ids(&largest, "a", LIMIT), Ok("b"));
    Ok(())
}


#[test]
fn every_unusable_form_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    let long = format!("a:{}:1:0", "x".repeat(LIMIT + 1));
    let cases: Vec<(Vec<String>, IdentityRefusal)> = vec![
        (ids(&[]), IdentityRefusal::MissingId),
        (ids(&["a:b:1:0", "a:b:1:1"]), IdentityRefusal::RepeatedId),
        (ids(&["a:b:1"]), IdentityRefusal::WrongPartCount),
        (ids(&["a:b:1:0:9"]), IdentityRefusal::WrongPartCount),
        (ids(&["a:b:1:0:9:8:7"]), IdentityRefusal::WrongPartCount),
        (ids(&[""]), IdentityRefusal::WrongPartCount),
        (ids(&["b:agent:1:0"]), IdentityRefusal::WrongTenant),
        (ids(&["A:agent:1:0"]), IdentityRefusal::WrongTenant),
        (ids(&[":agent:1:0"]), IdentityRefusal::WrongTenant),
        (ids(&["a::1:0"]), IdentityRefusal::BadAgent),
        (ids(&["a:ag ent:1:0"]), IdentityRefusal::BadAgent),
        (ids(&["a:ag.ent:1:0"]), IdentityRefusal::BadAgent),
        (ids(&["a:agent\u{e9}:1:0"]), IdentityRefusal::BadAgent),
        (ids(&[long.as_str()]), IdentityRefusal::BadAgent),
        (ids(&["a:b:01:0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b:+1:0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b:-1:0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b::0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b:x:0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b:18446744073709551616:0"]), IdentityRefusal::BadSequence),
        (ids(&["a:b:1:00"]), IdentityRefusal::BadIndex),
        (ids(&["a:b:1:+0"]), IdentityRefusal::BadIndex),
        (ids(&["a:b:1:"]), IdentityRefusal::BadIndex),
        (ids(&["a:b:1: 0"]), IdentityRefusal::BadIndex),
    ];
    cases
        .iter()
        .for_each(|(values, refusal)| assert_eq!(agent_from_ids(values, "a", LIMIT), Err(*refusal), "{values:?}"));
    Ok(())
}


#[test]
fn the_pieces_have_their_own_rules() -> Result<(), Box<dyn Error>> {
    assert_eq!(single_id(&ids(&["x"])), Ok("x"));
    assert!(is_canonical::<u64>("0") && is_canonical::<usize>("10"));
    assert!(!is_canonical::<u64>("00") && !is_canonical::<u64>("") && !is_canonical::<u64>("-0"));
    assert!(is_agent_id("a-b_C9", LIMIT) && !is_agent_id("", LIMIT) && !is_agent_id("ab", 1));
    assert_eq!(stored_time(Some(STORED)), Ok(STORED));
    assert_eq!(stored_time(None), Err(IdentityRefusal::NoStoredTime));
    let names: Vec<String> = [
        IdentityRefusal::MissingId,
        IdentityRefusal::RepeatedId,
        IdentityRefusal::WrongPartCount,
        IdentityRefusal::WrongTenant,
        IdentityRefusal::BadAgent,
        IdentityRefusal::BadSequence,
        IdentityRefusal::BadIndex,
        IdentityRefusal::NoStoredTime,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        names,
        [
            "no_message_id",
            "repeated_message_id",
            "wrong_part_count",
            "tenant_mismatch",
            "bad_agent_id",
            "bad_sequence",
            "bad_index",
            "no_stored_time"
        ]
    );
    Ok(())
}


#[test]
fn counts_are_saturating_per_class_and_named_by_class() -> Result<(), Box<dyn Error>> {
    let mut counts = IdentityCounts::default();
    REFUSAL_CLASSES.iter().for_each(|class| count_refusal(&mut counts, *class));
    count_refusal(&mut counts, IdentityRefusal::BadIndex);
    assert_eq!(
        counts_text(&counts),
        "no_message_id=1 repeated_message_id=1 wrong_part_count=1 tenant_mismatch=1 bad_agent_id=1 bad_sequence=1 bad_index=2 no_stored_time=1"
    );
    let mut total = IdentityCounts::default();
    add_counts(&mut total, &counts);
    add_counts(&mut total, &counts);
    assert_eq!(total.classes.iter().sum::<u64>(), counts.classes.iter().sum::<u64>() * DOUBLED);
    let full = IdentityCounts {
        classes: [u64::MAX; REFUSAL_CLASS_COUNT],
    };
    add_counts(&mut total, &full);
    count_refusal(&mut total, IdentityRefusal::MissingId);
    assert!(total.classes.iter().all(|amount| *amount == u64::MAX));
    assert_eq!(counts_text(&IdentityCounts::default()), "");
    let positions: Vec<usize> = REFUSAL_CLASSES.iter().map(|class| class_position(*class)).collect();
    assert_eq!(positions, (0..REFUSAL_CLASS_COUNT).collect::<Vec<_>>());
    Ok(())
}
