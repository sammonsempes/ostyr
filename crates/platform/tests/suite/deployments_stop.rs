//! What stops a deployment while an advance runs, and what a late answer still changes: the stored failures, the live file, the right of the caller.
use crate::deployments_site::{
    advance_while, audit_lines, code_of, confirmed_advance, digest_now, example_with, held, locked, log_of, order_of, parsed, plant, reads_of, send,
    set_file, set_roles, site, states_of, used, Held, Site, DEPLOYER, NAME, NOW, POOL, READER, REFRESH, REQUEST,
};
use crate::types::{TestError, TestResult};
use agent_command::deploy::DEPLOY_FAILURE_WORDS;
use command_issue::error::IssueError;
use command_issue::order::PublishRefusal;
use patch_rollout::deploy::next_devices;
use patch_rollout::types::{Decision, FailureReason};
use platform::deployments::{device_runs, hold_of, stopper_of};
use platform::deployments_outcome::{NO_OUTCOME, OUTCOME_CONFLICT};
use platform::deployments_store::{reason_of, RunRow, RunState, INTERRUPTED_ISSUE, STOP_WORDS};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;


const OK: u16 = 200;


const CONFLICT: u16 = 409;


const UNAVAILABLE: u16 = 503;


const SEQUENCE: i64 = 7;


const PATIENCE: i64 = 60 + 4_500 + 3_600;


const LOOSE: usize = 9;


const CROWD: usize = 40;


const READ_CAP: usize = 32;


const CALLS: usize = 3;


const TWO: usize = 2;


const WAVE: usize = 5;


const DIGEST_CUT: usize = 12;


const QUIET_COUNTS: usize = 4;


const FIRST_READS: usize = 5;


/// The words the platform stores that stop nothing by themselves.
const COMMON_WORDS: [&str; 4] = [NO_OUTCOME, "publish_unconfirmed", "no_key", "agent_limit"];


/// One wave of `count` devices, stopped once more than `allowed` of them failed.
fn wave_of(count: usize, allowed: usize) -> Result<patch_rollout::types::DeploymentFile, TestError> {
    let devices: String = (1..=count).map(|index| format!("          - d-{index:02}\n")).collect();
    parsed(&format!(
        "tenant: acme\ndeployments:\n  - name: {NAME}\n    manager: apt\n    package: nginx\n    version: 1.2.3\n    stop_after_failures: {allowed}\n    \
         waves:\n      - devices:\n{devices}"
    ))
}


fn count(body: &Value, field: &str) -> Option<u64> {
    body.get(field).and_then(Value::as_u64)
}


/// An order closed by silence long ago.
fn silent(device: &str, reason: &str, digest: &str) -> Held {
    let ordered = held(device, "issued", None, digest);
    Held {
        started_at: NOW - PATIENCE - 1,
        issued_at: Some(NOW - PATIENCE - 1),
        expires_at: Some(NOW - PATIENCE - 1),
        sequence: Some(SEQUENCE),
        finished_at: Some(1),
        state: "failed".to_owned(),
        reason: Some(reason.to_owned()),
        ..ordered
    }
}


async fn refresh(site: &Site) -> Result<(u16, Value), TestError> {
    send(site, "POST", REFRESH, Some(DEPLOYER), "").await
}


/// What the reader double was asked, device by device.
fn devices_read(site: &Site) -> Vec<String> {
    reads_of(site)
        .iter()
        .filter_map(|line| line.split(' ').nth(TWO).map(str::to_owned))
        .collect()
}


fn reason_in(site: &Site, device: &str) -> Option<String> {
    states_of(site)
        .into_iter()
        .find(|(name, _state, _reason)| name == device)
        .and_then(|(_name, _state, reason)| reason)
}


#[test]
fn the_stop_words_given_to_the_store_are_the_ones_the_wave_decision_stops_on() -> TestResult {
    let stored: BTreeSet<&str> = DEPLOY_FAILURE_WORDS.iter().chain(&COMMON_WORDS).chain(&STOP_WORDS).copied().collect();
    for word in stored {
        assert_eq!(STOP_WORDS.contains(&word), reason_of(word) != FailureReason::Other, "{word}");
        assert!(!word.contains(','));
    }
    let own = [
        "rollback_failed",
        "interrupted",
        "protected_package_lost",
        INTERRUPTED_ISSUE,
        OUTCOME_CONFLICT,
    ];
    assert_eq!(BTreeSet::from(STOP_WORDS), BTreeSet::from(own));
    Ok(())
}


/// The machine is the one `halt_of` stopped on: the first that stops at once in file order, else the one past the limit.
#[test]
fn the_machine_named_is_the_one_the_wave_decision_stopped_on() -> TestResult {
    for (allowed, words, expected) in [
        (1, vec!["busy"], Some(("waiting_on_failure", "d-01"))),
        (1, vec!["busy", "busy", "busy"], Some(("too_many_failures", "d-02"))),
        (0, vec!["busy", "interrupted_issue", "rollback_failed"], Some(("interrupted", "d-02"))),
        (LOOSE, vec!["busy", "busy", "outcome_conflict"], Some(("interrupted", "d-03"))),
        (LOOSE, Vec::new(), None),
    ] {
        let file = wave_of(words.len().max(1), allowed)?;
        let entry = file.deployments.first().ok_or("no entry")?;
        let rows: Vec<RunRow> = words
            .iter()
            .enumerate()
            .map(|(index, word)| RunRow {
                device: format!("d-{:02}", index + 1),
                state: RunState::Failed { reason: (*word).to_owned() },
            })
            .rev()
            .collect();
        let runs = device_runs(entry, &rows).map_err(|refusal| refusal.code)?;
        let decision = next_devices(entry, &runs, crate::deployments_site::fixed_clock())?;
        let hold = hold_of(entry, &decision, &rows);
        assert_eq!(hold.as_ref().map(|held| (held.word, held.device.as_str())), expected);
        assert_eq!(matches!(decision, Decision::Stopped { .. }), stopper_of(entry, &rows).is_some());
    }
    Ok(())
}


/// The failures another call stores while the first order is on its way: the limit of the entry holds, a stop word needs no limit.
#[tokio::test]
async fn a_failure_another_call_stored_stops_the_wave_under_way_by_the_limit_of_the_entry() -> TestResult {
    let stops = STOP_WORDS.map(|word| (LOOSE, vec![word], Some((stop_shown(word), "d-03"))));
    let counted = [
        (1, vec!["install_failed"], None),
        (1, vec!["install_failed", "busy"], Some(("too_many_failures", "d-04"))),
        (0, vec!["install_failed"], Some(("too_many_failures", "d-03"))),
    ];
    for (allowed, words, stop) in counted.into_iter().chain(stops) {
        let site = site()?;
        set_file(&site, Some(wave_of(WAVE, allowed)?));
        let digest = digest_now(&site, NAME)?;
        let (status, body) = advance_while(&site, &|| {
            let failed = ["d-03", "d-04"]
                .into_iter()
                .zip(&words)
                .map(|(device, word)| held(device, "failed", Some(word), &digest));
            locked(&site.world.rows).extend(failed);
            Ok(())
        })
        .await?;
        assert_eq!(status, OK, "{body}");
        assert_eq!(body.get("stopped"), Some(&json!(stop.map(|(word, _device)| word))), "{words:?}: {body}");
        assert_eq!(body.get("stopped_by"), Some(&json!(stop.map(|(_word, device)| device))), "{body}");
        if stop.is_some() {
            assert_eq!(body.get("issued"), Some(&json!(["d-01"])));
            assert_eq!(body.get("deferred"), Some(&json!(["d-02", "d-03", "d-04", "d-05"])));
            assert!(reason_in(&site, "d-02").is_none() && !states_of(&site).iter().any(|(device, _, _)| device == "d-02"));
        } else {
            assert_eq!(body.get("issued"), Some(&json!(["d-01", "d-02", "d-04", "d-05"])));
            assert_eq!(body.get("already_taken"), Some(&json!(["d-03"])));
        }
        let record = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?;
        let named = stop.map_or("-", |(_word, device)| device);
        assert_eq!(record.pointer("/parameters/stopped_by"), Some(&json!(named)), "{record}");
        assert_eq!(record.get("outcome"), Some(&json!(if stop.is_some() { "failure" } else { "success" })));
    }
    Ok(())
}


fn stop_shown(word: &'static str) -> &'static str {
    if [INTERRUPTED_ISSUE, OUTCOME_CONFLICT].contains(&word) {
        "interrupted"
    } else {
        word
    }
}


/// A stop whose rows cannot be read is still a stop, and says so.
#[tokio::test]
async fn a_stop_that_cannot_be_read_back_still_stops_the_wave() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let (status, body) = advance_while(&site, &|| {
        locked(&site.world.rows).push(held("srv-1", "failed", Some("interrupted"), &digest));
        *locked(&site.world.failing) = Some("run");
        Ok(())
    })
    .await?;
    assert_eq!((status, body.get("stopped")), (OK, Some(&json!("deployment_stopped"))), "{body}");
    assert_eq!(
        (body.get("stopped_by"), body.get("deferred")),
        (Some(&Value::Null), Some(&json!(["pilot-2"])))
    );
    Ok(())
}


/// The devices come from the one read of the file; before each further order the live entry must still be the one confirmed.
#[tokio::test]
async fn an_entry_changed_removed_or_of_another_tenant_stops_the_wave_and_a_change_beside_it_does_not() -> TestResult {
    let mut elsewhere = example_with("nginx-security", "nginx-security")?;
    elsewhere.tenant = "other".to_owned();
    let mut renamed = example_with("nginx-security", "nginx-security")?;
    renamed.deployments.first_mut().ok_or("no entry")?.name = "nginx-other".to_owned();
    let mut alone = example_with("nginx-security", "nginx-security")?;
    alone.deployments.remove(0);
    for (file, goes_on) in [
        (Some(example_with("1.26.3-3+deb13u1", "1.26.3-4")?), false),
        (Some(renamed), false),
        (Some(alone), false),
        (Some(elsewhere), false),
        (None, false),
        (Some(example_with("24.09", "24.10")?), true),
    ] {
        let site = site()?;
        let (status, body) = advance_while(&site, &|| {
            set_file(&site, file.clone());
            Ok(())
        })
        .await?;
        let (issued, deferred, stopped) = if goes_on {
            (vec!["pilot-1", "pilot-2"], Vec::new(), None)
        } else {
            (vec!["pilot-1"], vec!["pilot-2"], Some("digest_changed"))
        };
        assert_eq!((status, body.get("issued")), (OK, Some(&json!(issued))), "{body}");
        assert_eq!(
            (body.get("deferred"), body.get("stopped")),
            (Some(&json!(deferred)), Some(&json!(stopped)))
        );
        assert_eq!(log_of(&site).contains(&"start pilot-2".to_owned()), goes_on);
        assert_eq!(body.get("stopped_by"), Some(&Value::Null));
    }
    Ok(())
}


#[tokio::test]
async fn a_right_removed_while_the_advance_runs_defers_the_rest_by_name() -> TestResult {
    for (roles, goes_on) in [(vec!["viewer"], false), (Vec::new(), false), (vec!["viewer", "deployer"], true)] {
        let site = site()?;
        let (status, body) = advance_while(&site, &|| set_roles(&site.state, &site.dir, DEPLOYER, &roles)).await?;
        assert_eq!(status, OK, "{body}");
        let (issued, stopped) = if goes_on {
            (vec!["pilot-1", "pilot-2"], None)
        } else {
            (vec!["pilot-1"], Some("permission_removed"))
        };
        assert_eq!((body.get("issued"), body.get("stopped")), (Some(&json!(issued)), Some(&json!(stopped))));
        assert_eq!(log_of(&site).contains(&"start pilot-2".to_owned()), goes_on);
        let record = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?;
        assert_eq!(record.pointer("/parameters/deferred"), Some(&json!(if goes_on { "0" } else { "1" })));
        assert_eq!(record.pointer("/parameters/stopped"), Some(&json!(stopped.unwrap_or("-"))));
    }
    Ok(())
}


/// Each order is signed with the deployment, the digest and the confirmation it comes from: after a crash the record of the order still says them.
#[tokio::test]
async fn each_order_carries_its_deployment_its_digest_and_its_confirmation() -> TestResult {
    let site = site()?;
    confirmed_advance(&site, REQUEST).await?;
    let digest = digest_now(&site, NAME)?;
    let note = vec![
        ("deployment", NAME.to_owned()),
        ("entry_digest", digest.chars().take(DIGEST_CUT).collect()),
        ("deployment_request", REQUEST.to_owned()),
    ];
    assert_eq!(*locked(&site.world.notes), vec![note; TWO]);
    Ok(())
}


#[tokio::test]
async fn a_failed_order_of_a_device_named_like_a_credential_hides_nothing_in_the_record() -> TestResult {
    let site = site()?;
    set_file(&site, Some(example_with("pilot-1", "pc-token")?));
    locked(&site.world.outcomes).insert("pc-token".to_owned(), |_order| IssueError::NoKey);
    confirmed_advance(&site, REQUEST).await?;
    let record = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?;
    assert_eq!(record.pointer("/parameters/failed"), Some(&json!("no_key:pc-token")), "{record}");
    Ok(())
}


/// After the silence only a stop word, a conflict included, is stored; everything else leaves the row as it was.
#[tokio::test]
async fn a_late_answer_changes_a_row_closed_by_silence_only_when_it_stops_the_deployment() -> TestResult {
    let line = |rest: &str| format!("{} {rest}\n", NOW - PATIENCE);
    let stops = ["rollback_failed", "interrupted", "protected_package_lost"].map(|word| (line(&format!("failure {word}")), Some(word), 0));
    let others = [
        (format!("{}{}", line("success ok"), line("failure busy")), Some(OUTCOME_CONFLICT), 0),
        (format!("{}{}", line("success ok"), line("failure interrupted")), Some("interrupted"), 0),
        (line("success ok"), None, 0),
        (line("failure install_failed"), None, 0),
        (String::new(), None, 0),
        (line("failure nice"), None, 1),
        ("!malformed\n".to_owned(), None, 1),
        ("!down\n".to_owned(), None, 1),
    ];
    for (lines, word, unreadable) in others.into_iter().chain(stops) {
        for before in [NO_OUTCOME, "publish_unconfirmed"] {
            let site = site()?;
            *locked(&site.world.rows) = vec![silent("pilot-1", before, &digest_now(&site, NAME)?)];
            plant(&site, "pilot-1", SEQUENCE, &lines)?;
            let (status, body) = refresh(&site).await?;
            assert_eq!(status, OK, "{body}");
            assert_eq!(reason_in(&site, "pilot-1").as_deref(), Some(word.unwrap_or(before)), "{lines}");
            let named = word.map_or(json!([]), |reason| json!([{"device": "pilot-1", "reason": reason}]));
            assert_eq!(body.get("settled_failed"), Some(&named), "{lines}");
            assert_eq!(count(&body, "outcome_unreadable"), Some(unreadable), "{lines}");
            assert_eq!(
                ["waiting", "unread", "raced", "closed"].map(|field| count(&body, field)),
                [Some(0); QUIET_COUNTS],
                "{lines}: {body}"
            );
            let finished = locked(&site.world.rows).first().and_then(|row| row.finished_at);
            assert_eq!(finished, Some(if word.is_some() { NOW } else { 1 }));
            assert_eq!(body.get("settled_succeeded"), Some(&json!([])));
        }
    }
    Ok(())
}


/// One silent machine is under the limit, so the wave goes on; the stop word it sends late stops the call that reads it.
#[tokio::test]
async fn a_stop_word_after_the_silence_stops_the_next_advance() -> TestResult {
    for late in [false, true] {
        let site = site()?;
        *locked(&site.world.rows) = vec![silent("pilot-1", NO_OUTCOME, &digest_now(&site, NAME)?)];
        if late {
            plant(&site, "pilot-1", SEQUENCE, &format!("{} failure rollback_failed\n", NOW - PATIENCE))?;
        }
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        if late {
            assert_eq!((status, code_of(&body)), (CONFLICT, "deployment_stopped"), "{body}");
            assert!(body.to_string().contains("(pilot-1: rollback_failed)") && !used(&site, REQUEST), "{body}");
            assert!(locked(&site.world.actions).is_empty());
        } else {
            assert_eq!((status, body.get("issued")), (OK, Some(&json!(["pilot-2"]))), "{body}");
        }
    }
    Ok(())
}


/// The three readers of a stop agree: the advance, the detail and the list.
#[tokio::test]
async fn two_different_outcomes_stop_the_deployment_in_the_advance_the_detail_and_the_list() -> TestResult {
    let site = site()?;
    *locked(&site.world.rows) = vec![held("pilot-1", "issued", None, &digest_now(&site, NAME)?)];
    plant(&site, "pilot-1", 1, &format!("{NOW} success ok\n{NOW} failure busy\n"))?;
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, code_of(&body)), (CONFLICT, "deployment_stopped"));
    assert!(body.to_string().contains("(pilot-1: interrupted)"), "{body}");
    assert_eq!(reason_in(&site, "pilot-1").as_deref(), Some(OUTCOME_CONFLICT));
    let (_ok, detail) = send(&site, "GET", "/deployments/nginx-security", Some(READER), "").await?;
    assert_eq!(
        (detail.get("stopped"), detail.get("stopped_by")),
        (Some(&json!("interrupted")), Some(&json!("pilot-1")))
    );
    let (_fine, list) = send(&site, "GET", "/deployments", Some(READER), "").await?;
    assert_eq!(list.pointer("/deployments/0/stopped"), Some(&json!("interrupted")), "{list}");
    Ok(())
}


/// The own orders first, then those of other runs, then the late ones: each call goes on where the last one stopped among the late, and the late never move the turn of the others.
#[tokio::test]
async fn the_late_reads_come_last_and_turn_on_their_own() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wave_of(CROWD, LOOSE)?));
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = (1..=CROWD).map(|index| silent(&format!("d-{index:02}"), NO_OUTCOME, &digest)).collect();
    for call in 1..=CALLS {
        let (_status, body) = refresh(&site).await?;
        assert_eq!(count(&body, "unread"), Some(u64::try_from(CROWD - READ_CAP)?), "{body}");
        assert_eq!(count(&body, "waiting"), Some(0));
        assert_eq!(devices_read(&site).len(), READ_CAP * call);
    }
    assert_eq!(devices_read(&site).into_iter().collect::<BTreeSet<_>>().len(), CROWD);

    let mixed = crate::deployments_site::site()?;
    let current = digest_now(&mixed, NAME)?;
    let old = silent("srv-3", NO_OUTCOME, &"0".repeat(current.len()));
    *locked(&mixed.world.rows) = vec![
        silent("srv-2", NO_OUTCOME, &current),
        Held {
            state: "issued".to_owned(),
            reason: None,
            finished_at: None,
            ..old
        },
        held("pilot-1", "issued", None, &current),
        held("pilot-2", "issued", None, &current),
        held("srv-1", "issued", None, &current),
    ];
    plant(&mixed, "srv-3", SEQUENCE, "!down\n")?;
    refresh(&mixed).await?;
    assert_eq!(devices_read(&mixed), ["pilot-1", "pilot-2", "srv-1", "srv-3", "srv-2"]);
    locked(&mixed.world.rows).push(silent("srv-3", NO_OUTCOME, &current));
    refresh(&mixed).await?;
    let second: Vec<String> = devices_read(&mixed).into_iter().skip(FIRST_READS).collect();
    assert_eq!(second, ["pilot-2", "srv-1", "pilot-1", "srv-3", "srv-3", "srv-2"]);
    Ok(())
}


#[tokio::test]
async fn a_late_answer_meets_a_full_pool_another_call_and_a_broken_store() -> TestResult {
    let stopped = || -> Result<Site, TestError> {
        let site = site()?;
        *locked(&site.world.rows) = vec![silent("pilot-1", NO_OUTCOME, &digest_now(&site, NAME)?)];
        plant(&site, "pilot-1", SEQUENCE, &format!("{} failure interrupted\n", NOW - PATIENCE))?;
        Ok(site)
    };
    let full = stopped()?;
    let all = Arc::clone(&full.world.reads).acquire_many_owned(u32::try_from(POOL)?).await?;
    assert_eq!(count(&refresh(&full).await?.1, "unread"), Some(1));
    assert_eq!(reason_in(&full, "pilot-1").as_deref(), Some(NO_OUTCOME));
    drop(all);
    let raced = stopped()?;
    locked(&raced.world.answers).insert("late_failed", Vec::new());
    let (_status, body) = refresh(&raced).await?;
    assert_eq!((count(&body, "raced"), body.get("settled_failed")), (Some(1), Some(&json!([]))), "{body}");
    let broken = stopped()?;
    *locked(&broken.world.failing) = Some("late_failed");
    assert_eq!(refresh(&broken).await?.0, UNAVAILABLE);
    Ok(())
}


/// An order that never left stops its own call and names its machine; the numbers of an unconfirmed one are kept for the reading.
#[tokio::test]
async fn an_unconfirmed_order_names_its_machine_and_is_read_by_the_next_call() -> TestResult {
    let site = site()?;
    locked(&site.world.outcomes).insert("pilot-1".to_owned(), |_order| IssueError::Publish {
        issued: Box::new(order_of("acme", "pilot-1", command_issue::issue::IssueAction::Ping, 1)),
        refusal: PublishRefusal::TimedOut,
    });
    let (_status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(
        (body.get("stopped"), body.get("stopped_by")),
        (Some(&json!("publish_unconfirmed")), Some(&json!("pilot-1")))
    );
    plant(&site, "pilot-1", 1, &format!("{NOW} failure protected_package_lost\n"))?;
    refresh(&site).await?;
    assert_eq!(reason_in(&site, "pilot-1").as_deref(), Some("protected_package_lost"));
    Ok(())
}
