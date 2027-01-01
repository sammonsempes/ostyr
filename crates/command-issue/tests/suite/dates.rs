use crate::key::{seed_file, seed_hex};
use crate::order::{log_commits, logging_hook, names, new_log, recording};
use crate::roles::{base_of, deploy_action, desktop_action, policy_action, scan_action, shell_action, single, update_action};
use crate::support::{
    count_of, drain, locked, order_issuer_with, pair_of, request, rig, AGENT, DEPLOY_SEED_BYTE, DESKTOP_SEED_BYTE, POLICY_SEED_BYTE,
    RELEASE_SEED_BYTE, SCAN_SEED_BYTE, SEED_BYTE, SHELL_SEED_BYTE, START,
};
use crate::types::KeyChange;
use agent_command::model::KeyClass;
use arc_swap::ArcSwap;
use command_issue::error::{IssueError, KeyRefusal, PairError};
use command_issue::issue::IssueAction;
use command_issue::key::{dates_or_refusal, lifetime_of, load_pair, swap_pair, OutOfDates, Role};
use command_issue::order::issue_order;
use command_issue::sequence::ALLOCATE_SQL;
use std::collections::BTreeSet;
use std::error::Error;
use std::sync::atomic::Ordering;
use tempfile::tempdir;


const BAD_DATES: usize = 2;


const OTHER_FAULTS: usize = 5;


const SECOND_LATE: u64 = 1;


const FOREIGN_SEED_BYTE: u8 = 0x71;


pub const ROLES: [(Role, u8); 7] = [
    (Role::Routine, SEED_BYTE),
    (Role::Release, RELEASE_SEED_BYTE),
    (Role::Policy, POLICY_SEED_BYTE),
    (Role::Desktop, DESKTOP_SEED_BYTE),
    (Role::Shell, SHELL_SEED_BYTE),
    (Role::Deploy, DEPLOY_SEED_BYTE),
    (Role::AvScan, SCAN_SEED_BYTE),
];


/// The dates of a key that ended one second too early for an order of `role`, then of one that starts in one second.
fn bad_dates(role: Role) -> [OutOfDates; BAD_DATES] {
    [
        OutOfDates {
            refusal: KeyRefusal::ExpiresTooSoon,
            not_before: 0,
            not_after: START + lifetime_of(role) - SECOND_LATE,
        },
        OutOfDates {
            refusal: KeyRefusal::NotYetValid,
            not_before: START + SECOND_LATE,
            not_after: u64::MAX,
        },
    ]
}


#[test]
fn a_key_whose_only_fault_is_its_dates_loads_for_each_role_and_the_load_gives_the_dates() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    ROLES.iter().try_for_each(|(role, byte)| {
        let path = seed_file(dir.path(), &format!("{role:?}.seed"), &seed_hex(*byte))?;
        bad_dates(*role).iter().try_for_each(|expected| -> Result<(), Box<dyn Error>> {
            let (pair, mut key) = base_of(*role);
            (key.not_before, key.not_after) = (expected.not_before, expected.not_after);
            let loaded = load_pair(&path, &pair.key_id, &single(&pair, key), START, *role)?;
            assert_eq!(loaded.out_of_dates, Some(*expected), "{role:?}");
            assert_eq!((loaded.pair.key_id, loaded.pair.public_key), (pair.key_id, pair.public_key));
            Ok(())
        })?;
        let (pair, mut key) = base_of(*role);
        (key.not_before, key.not_after) = (START, START + lifetime_of(*role));
        assert_eq!(
            load_pair(&path, &pair.key_id, &single(&pair, key), START, *role)?.out_of_dates,
            None,
            "{role:?}"
        );
        Ok(())
    })
}


#[test]
fn every_other_fault_refuses_the_load_alone_with_an_ended_key_and_with_a_key_not_yet_valid() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    ROLES.iter().try_for_each(|(role, byte)| {
        let path = seed_file(dir.path(), &format!("{role:?}.seed"), &seed_hex(*byte))?;
        let other_class = if *role == Role::Routine {
            KeyClass::Sensitive
        } else {
            KeyClass::Routine
        };
        let foreign = pair_of(FOREIGN_SEED_BYTE, "foreign").public_key;
        let faults: [(KeyRefusal, KeyChange); OTHER_FAULTS] = [
            (KeyRefusal::PublicKeyMismatch, Box::new(move |key| key.public_key = foreign)),
            (KeyRefusal::WrongClass, Box::new(move |key| key.class = other_class)),
            (KeyRefusal::WrongScope, Box::new(|key| key.actions = None)),
            (
                KeyRefusal::WrongScope,
                Box::new(|key| key.actions = Some(BTreeSet::from(["isolate".to_owned()]))),
            ),
            (KeyRefusal::Revoked, Box::new(|key| key.revoked = true)),
        ];
        let dates = bad_dates(*role)
            .map(|bad| (bad.not_before, bad.not_after))
            .into_iter()
            .chain([(0, u64::MAX)]);
        dates.into_iter().try_for_each(|(not_before, not_after)| {
            faults.iter().try_for_each(|(expected, change)| -> Result<(), Box<dyn Error>> {
                let (pair, mut key) = base_of(*role);
                change(&mut key);
                (key.not_before, key.not_after) = (not_before, not_after);
                let refused = load_pair(&path, &pair.key_id, &single(&pair, key), START, *role).err().ok_or("loaded")?;
                assert!(
                    matches!(&refused, PairError::Key(found) if found == expected),
                    "{role:?} {expected:?} {not_before} {not_after}: {refused:?}"
                );
                Ok(())
            })
        })
    })
}


#[test]
fn only_the_two_refusals_of_time_give_dates_back() -> Result<(), Box<dyn Error>> {
    let (pair, key) = base_of(Role::Routine);
    let not_after = key.not_after;
    let keys = single(&pair, key);
    for refusal in [KeyRefusal::NotYetValid, KeyRefusal::ExpiresTooSoon] {
        let expected = OutOfDates {
            refusal,
            not_before: 0,
            not_after,
        };
        assert_eq!(dates_or_refusal(&keys, &pair.key_id, refusal), Ok(expected));
        assert_eq!(dates_or_refusal(&keys, "absent", refusal), Err(KeyRefusal::UnknownKey));
    }
    for refusal in [
        KeyRefusal::UnknownKey,
        KeyRefusal::PublicKeyMismatch,
        KeyRefusal::WrongClass,
        KeyRefusal::WrongScope,
        KeyRefusal::Revoked,
    ] {
        assert_eq!(dates_or_refusal(&keys, &pair.key_id, refusal), Err(refusal));
    }
    Ok(())
}


#[test]
fn a_swap_to_an_ended_key_is_done_and_said_and_one_to_a_revoked_ended_key_is_refused() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = seed_file(dir.path(), "routine.seed", &seed_hex(SEED_BYTE))?;
    let old = pair_of(FOREIGN_SEED_BYTE, "routine-0");
    let holder = ArcSwap::from_pointee(old.clone());
    let (pair, mut key) = base_of(Role::Routine);
    key.not_after = START;
    key.revoked = true;
    let refused = swap_pair(&holder, &path, &pair.key_id, &single(&pair, key.clone()), START, Role::Routine)
        .err()
        .ok_or("swapped")?;
    assert!(matches!(refused, PairError::Key(KeyRefusal::Revoked)), "{refused}");
    assert_eq!(holder.load().public_key, old.public_key);
    key.revoked = false;
    let said = swap_pair(&holder, &path, &pair.key_id, &single(&pair, key), START, Role::Routine)?;
    assert_eq!(
        said,
        Some(OutOfDates {
            refusal: KeyRefusal::ExpiresTooSoon,
            not_before: 0,
            not_after: START,
        })
    );
    assert_eq!(holder.load().public_key, pair.public_key);
    Ok(())
}


#[tokio::test]
async fn each_role_signs_in_the_last_second_its_key_covers_and_nothing_leaves_in_the_next() -> Result<(), Box<dyn Error>> {
    let actions = [
        (Role::Routine, IssueAction::Ping),
        (Role::Release, update_action()),
        (Role::Policy, policy_action()),
        (Role::Desktop, desktop_action()),
        (Role::Shell, shell_action()),
        (Role::Deploy, deploy_action()),
        (Role::AvScan, scan_action()),
    ];
    for (role, action) in actions {
        let mut rig = rig().await?;
        let id = base_of(role).0.key_id;
        rig.keys.keys.get_mut(&id).ok_or("no key")?.not_after = START + lifetime_of(role);
        let (events, orders) = new_log();
        log_commits(&rig, &events);
        let hook = logging_hook(&events);
        let publish = recording(&events, &orders, Ok(()));
        let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
        let issued = issue_order(&issuer, &request(AGENT, action.clone())).await?;
        assert_eq!((issued.sequence, issued.expires_at), (1, START + lifetime_of(role)), "{role:?}");
        rig.now.store(START + SECOND_LATE, Ordering::SeqCst);
        let refused = issue_order(&issuer, &request(AGENT, action)).await.err().ok_or("issued")?;
        assert!(
            matches!(refused, IssueError::KeyUnusable(KeyRefusal::ExpiresTooSoon)),
            "{role:?} {refused}"
        );
        assert_eq!(names(&events), ["hook", "commit", "publish"], "{role:?}");
        assert_eq!(locked(&orders).len(), 1);
        assert_eq!(rig.script.counter.load(Ordering::SeqCst), 1);
        let statements = drain(&mut rig.fake.statements);
        assert_eq!(count_of(&statements, ALLOCATE_SQL), 1, "{role:?}");
    }
    Ok(())
}
